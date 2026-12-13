# Assessment report — acme-api

Baseline Protocol 0.1.1 · crosswalk 0.2.0 (seed) · validator 0.6.0

## 1. Scope and basis of assessment

| | |
|---|---|
| Subject | acme-api |
| Boundary | The production API, its PostgreSQL datastore, and the CI pipeline that deploys them. Excludes the marketing site and internal analytics. |
| Repository | — |
| Commit assessed | `c438f5a0e74e909da8748c25de300eb475f9f36d` |
| Coverage | point-in-time as at 2026-12-12 |
| Executed by | self-hosted |
| Verification tier | attested |
| Run | 2026-12-12T01:52:33+00:00 → 2026-12-12T01:52:35+00:00 |

**Independence.** Execution and reporting were controlled by the assessed organization. This record supports the Attested tier only and carries no independence claim.

**Paths excluded from source scanning.** Baseline's own output is committed to this repository, and a report that quotes what a secret scanner matched would otherwise become the next run's finding. These paths are skipped by the source-scanning checks only, and are declared in `baseline-scope.json`:

- `compliance/baseline/`

Nothing else is excluded, and values matching credential patterns are masked in §6.1 wherever they appear — the file and line survive, the value does not.

### 1.1 Components in scope

| Component | Type | Description |
|---|---|---|
| acme-api | software | Python service, deployed to ECS from this repository |
| acme-db | service | PostgreSQL 16, managed, single-tenant, holds customer PII |
| deploy pipeline | process | GitHub Actions workflow with OIDC to AWS; no long-lived keys |

## 2. Summary of results

| Result | Controls |
|---|---|
| Exception | 5 |
| Exception — deviation accepted | 1 |
| Undetermined (not tested) | 8 |
| Awaiting attestation | 3 |
| Not applicable | 1 |
| Satisfied | 8 |
| **Total** | **26** |

**6 exception(s)** are listed in §5 with remediation dates.

### 2.1 Coverage by framework

| Framework | References touched | Satisfied | Exceptions | Not tested |
|---|---|---|---|---|
| HIPAA Security Rule, 45 CFR Part 164 Subpart C | 18 | 8 | 5 | 5 |
| ISO/IEC 27001:2022 Annex A | 27 | 8 | 7 | 12 |
| ISO/IEC 42001:2023 Annex A (AI management) | 20 | 6 | 0 | 14 |
| NIST SP 800-171 Rev. 3 | 24 | 9 | 8 | 7 |
| NIST SP 800-53 Rev. 5 | 39 | 6 | 9 | 24 |
| NIST AI Risk Management Framework 1.0 | 22 | 5 | 0 | 17 |
| AICPA Trust Services Criteria (SOC 2) | 22 | 5 | 7 | 10 |

> Coverage is not compliance. These counts describe the control references this assessment reached, not an opinion on the framework as a whole.

## 3. Control-by-control results

Baseline control identifiers. Each framework's own numbering follows in §4.

| Control | Implementation | Result | Method | Evidence |
|---|---|---|---|---|
| **BL-AC-01** — Account lifecycle is managed and evidenced | — not stated | Satisfied | Examine / Interview | E-001 |
| **BL-AC-02** — Access is enforced by policy, not convention | — not stated | Satisfied | Examine / Interview (test not executable) | E-009, E-010 |
| **BL-IA-01** — Multi-factor authentication for privileged and remote access | implemented | Exception | Examine / Interview (test not executable) | E-021, E-022 |
| **BL-IA-02** — Secrets are not stored in source | implemented | Satisfied | Test | E-024 |
| **BL-AU-01** — Security-relevant events are logged with sufficient content | implemented | Satisfied | Test | E-008 |
| **BL-AU-02** — Logs are reviewed and anomalies are actioned | — not stated | Exception | Examine / Interview | E-020 |
| **BL-CM-01** — A baseline configuration exists and is version controlled | implemented | Exception | Examine / Interview (test not executable) | E-016, E-017 |
| **BL-CM-02** — Changes are reviewed before they reach production | implemented | Undetermined (not tested) | Test | E-011 |
| **BL-CM-03** — Least functionality — unused services and ports are off | — not stated | Undetermined (not tested) | Test | E-019 |
| **BL-SC-01** — Data in transit is encrypted with current protocols | — not stated | Undetermined (not tested) | Test | E-030 |
| **BL-SC-02** — Data at rest is encrypted | implemented | Undetermined (not tested) | Test | E-014 |
| **BL-RA-01** — Dependencies are scanned and known vulnerabilities are tracked | partial | Satisfied | Test | E-013 |
| **BL-SI-01** — Flaws are remediated within a defined window | — not stated | Exception | Examine / Interview | E-027 |
| **BL-CP-01** — Backups exist and restoration has been tested | not applicable | Not applicable | Examine / Interview | E-028 |
| **BL-IR-01** — An incident response process exists and has been exercised | — not stated | Exception | Examine / Interview | E-018 |
| **BL-PL-01** — Policy exists, is current, and is approved by an accountable role | implemented | Satisfied | Examine / Interview | E-025 |
| **BL-AI-01** — AI systems and agents are inventoried | — not stated | Undetermined (not tested) | Test | E-005 |
| **BL-AI-02** — Model, prompt and configuration changes are version controlled | — not stated | Undetermined (not tested) | Test | E-023, E-026 |
| **BL-AI-03** — AI credentials and service accounts are scoped and owned | — not stated | Exception — deviation accepted | Test | E-006 |
| **BL-AI-04** — Adversarial and red-team testing is performed and recorded | — not stated | Awaiting attestation | Examine / Interview | E-003 |
| **BL-AI-05** — Guardrail decisions are logged and reviewable | — not stated | Undetermined (not tested) | Test | E-015 |
| **BL-AI-06** — AI suppliers are classified and contracted | — not stated | Awaiting attestation | Examine / Interview | E-007 |
| **BL-AI-07** — Unsanctioned AI use is detected | — not stated | Satisfied | Examine / Interview | E-029 |
| **BL-AI-08** — AI incident scenarios have been exercised | — not stated | Awaiting attestation | Examine / Interview | E-004 |
| **BL-AI-09** — AI acceptable use is governed and understood | — not stated | Satisfied | Examine / Interview | E-002 |
| **BL-AI-10** — Training and fine-tuning data provenance is recorded | — not stated | Undetermined (not tested) | Test | E-012 |

- `BL-CP-01` excluded: No persistent state is held in this boundary; the datastore is assessed under a separate boundary with its own artifact.

### 3.1 Implementation statements

How the system owner says each control is implemented, and who is accountable for it. These are assertions by the organization; §3 records what was independently tested.

**BL-IA-01 — Multi-factor authentication for privileged and remote access**  
Status: implemented · Responsible role: Head of Security (Dana Reyes) · Components: acme-api, deploy pipeline  
All human access to the AWS account and to the code host requires WebAuthn or TOTP. The identity provider enforces this at the organization level; there is no local-password path to production. Break-glass credentials are held offline and their use pages the security lead.

**BL-IA-02 — Secrets are not stored in source**  
Status: implemented · Responsible role: Engineering Manager (Jo Park) · Components: acme-api, deploy pipeline  
Secrets are held in AWS Secrets Manager and injected at task start. A pre-commit hook and a CI check reject candidate secrets in tracked files; the CI check is the authoritative one, since hooks can be bypassed.

**BL-AU-01 — Security-relevant events are logged with sufficient content**  
Status: implemented · Responsible role: SRE Lead (Sam Idris) · Components: acme-api, acme-db  
The API emits one structured JSON event per request carrying actor, action, object and timestamp, shipped to CloudWatch with a 400-day retention policy. Datastore audit logging is enabled at the engine level.

**BL-CM-01 — A baseline configuration exists and is version controlled**  
Status: implemented · Responsible role: SRE Lead (Sam Idris) · Components: deploy pipeline  
All infrastructure is declared in Terraform in this repository and applied only through the deploy pipeline. Console changes are detected by drift detection and reverted.

**BL-CM-02 — Changes are reviewed before they reach production**  
Status: implemented · Responsible role: Engineering Manager (Jo Park) · Components: deploy pipeline  
The default branch requires one approving review and blocks direct pushes. The approval must come from someone other than the author.

**BL-SC-02 — Data at rest is encrypted**  
Status: implemented · Responsible role: SRE Lead (Sam Idris) · Components: acme-db  
Encryption at rest is provided by the managed datastore with a customer-managed KMS key. No application-layer encryption is applied.

**BL-RA-01 — Dependencies are scanned and known vulnerabilities are tracked**  
Status: partial · Responsible role: Engineering Manager (Jo Park) · Components: acme-api  
Dependency scanning runs nightly and on every pull request. Results are written to evidence/dependency-scan.json. Scanning is in place but the scheduled job has not been running since the pipeline migration.

**BL-PL-01 — Policy exists, is current, and is approved by an accountable role**  
Status: implemented · Responsible role: Head of Security (Dana Reyes)  
Policies are held in the policy register, reviewed annually, and approved by the Head of Security. Generated drafts are reviewed line by line before approval, not approved as a batch.

### 3.2 Statement and evidence coverage

| | Controls |
|---|---|
| Stated **and** evidenced | BL-AU-01, BL-CM-01, BL-IA-01, BL-IA-02, BL-PL-01, BL-RA-01 |
| Stated, not yet evidenced | BL-CM-02, BL-SC-02 |
| Evidenced, no statement | BL-AC-01, BL-AC-02, BL-AI-07, BL-AI-09, BL-AU-02, BL-IR-01, BL-SI-01 |
| Neither | BL-AI-01, BL-AI-02, BL-AI-03, BL-AI-04, BL-AI-05, BL-AI-06, BL-AI-08, BL-AI-10, BL-CM-03, BL-SC-01 |
| Not applicable | BL-CP-01 |

An assertion with no evidence and evidence with no assertion are both incomplete, and they fail differently: the first is unverified, the second is unexplained.

## 4. Results in each framework's own numbering

The same evidence, pivoted onto the reference numbers an assessor works from.

### 4.1 HIPAA Security Rule, 45 CFR Part 164 Subpart C

| Section | Result | Baseline control | Evidence |
|---|---|---|---|
| `164.308(a)(1)(ii)(A)` | Satisfied | BL-RA-01 | E-013 |
| `164.308(a)(1)(ii)(D)` | Exception | BL-AU-02 | E-020 |
| `164.308(a)(3)` | Satisfied | BL-AC-01 | E-001 |
| `164.308(a)(4)` | Satisfied | BL-AC-01 | E-001 |
| `164.308(a)(5)(ii)(B)` | Exception | BL-CM-03, BL-SI-01 | E-019, E-027 |
| `164.308(a)(5)(ii)(D)` | Satisfied | BL-IA-02 | E-024 |
| `164.308(a)(6)(ii)` | Exception | BL-IR-01 | E-018 |
| `164.308(a)(7)(ii)(A)` | Not applicable | BL-CP-01 | E-028 |
| `164.308(a)(7)(ii)(D)` | Not applicable | BL-CP-01 | E-028 |
| `164.308(a)(8)` | Exception | BL-CM-01, BL-CM-02 | E-011, E-016, E-017 |
| `164.312(a)(1)` | Satisfied | BL-AC-02 | E-009, E-010 |
| `164.312(a)(2)(iv)` | Undetermined (not tested) | BL-SC-02 | E-014 |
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
| `A.5.9` | Undetermined (not tested) | BL-AI-01 | E-005 |
| `A.5.15` | Satisfied | BL-AC-02 | E-009, E-010 |
| `A.5.16` | Satisfied | BL-AC-01 | E-001 |
| `A.5.17` | Exception — deviation accepted | BL-AI-03, BL-IA-02 | E-006, E-024 |
| `A.5.18` | Satisfied | BL-AC-01 | E-001 |
| `A.5.19` | Awaiting attestation | BL-AI-06 | E-007 |
| `A.5.21` | Awaiting attestation | BL-AI-06 | E-007 |
| `A.5.24` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `A.5.26` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `A.5.29` | Not applicable | BL-CP-01 | E-028 |
| `A.5.34` | Undetermined (not tested) | BL-AI-10 | E-012 |
| `A.5.37` | Satisfied | BL-PL-01 | E-025 |
| `A.6.3` | Satisfied | BL-AI-09 | E-002 |
| `A.8.2` | Satisfied | BL-AC-02 | E-009, E-010 |
| `A.8.3` | Satisfied | BL-AC-02 | E-009, E-010 |
| `A.8.5` | Exception | BL-IA-01 | E-021, E-022 |
| `A.8.8` | Exception | BL-AI-04, BL-RA-01, BL-SI-01 | E-003, E-013, E-027 |
| `A.8.9` | Exception | BL-CM-01 | E-016, E-017 |
| `A.8.12` | Undetermined (not tested) | BL-AI-10 | E-012 |
| `A.8.13` | Not applicable | BL-CP-01 | E-028 |
| `A.8.15` | Exception | BL-AI-05, BL-AU-01, BL-AU-02 | E-008, E-015, E-020 |
| `A.8.16` | Exception | BL-AI-05, BL-AU-02 | E-015, E-020 |
| `A.8.19` | Undetermined (not tested) | BL-AI-07, BL-CM-03 | E-019, E-029 |
| `A.8.24` | Undetermined (not tested) | BL-IA-02, BL-SC-01, BL-SC-02 | E-014, E-024, E-030 |
| `A.8.29` | Undetermined (not tested) | BL-AI-04, BL-CM-02 | E-003, E-011 |
| `A.8.32` | Undetermined (not tested) | BL-AI-02, BL-CM-02 | E-011, E-023, E-026 |

### 4.3 ISO/IEC 42001:2023 Annex A (AI management)

| Control | Result | Baseline control | Evidence |
|---|---|---|---|
| `A.2.2` | Satisfied | BL-AI-09 | E-002 |
| `A.2.3` | Satisfied | BL-AI-09 | E-002 |
| `A.3.2` | Satisfied | BL-AI-09 | E-002 |
| `A.4.2` | Undetermined (not tested) | BL-AI-01 | E-005 |
| `A.4.5` | Exception — deviation accepted | BL-AI-03 | E-006 |
| `A.4.6` | Satisfied | BL-AI-09 | E-002 |
| `A.6.2.3` | Undetermined (not tested) | BL-AI-02 | E-023, E-026 |
| `A.6.2.4` | Awaiting attestation | BL-AI-04 | E-003 |
| `A.6.2.5` | Undetermined (not tested) | BL-AI-02 | E-023, E-026 |
| `A.6.2.6` | Undetermined (not tested) | BL-AI-02, BL-AI-05, BL-AI-08 | E-004, E-015, E-023, E-026 |
| `A.6.2.7` | Undetermined (not tested) | BL-AI-01 | E-005 |
| `A.6.2.8` | Undetermined (not tested) | BL-AI-10 | E-012 |
| `A.7.3` | Undetermined (not tested) | BL-AI-10 | E-012 |
| `A.7.4` | Undetermined (not tested) | BL-AI-10 | E-012 |
| `A.7.5` | Undetermined (not tested) | BL-AI-10 | E-012 |
| `A.8.4` | Undetermined (not tested) | BL-AI-05, BL-AI-08 | E-004, E-015 |
| `A.9.2` | Satisfied | BL-AI-07 | E-029 |
| `A.9.4` | Satisfied | BL-AI-07 | E-029 |
| `A.10.2` | Awaiting attestation | BL-AI-06 | E-007 |
| `A.10.3` | Exception — deviation accepted | BL-AI-03, BL-AI-06 | E-006, E-007 |

### 4.4 NIST SP 800-171 Rev. 3

| Requirement | Result | Baseline control | Evidence |
|---|---|---|---|
| `03.01.01` | Satisfied | BL-AC-01 | E-001 |
| `03.01.02` | Satisfied | BL-AC-02 | E-009, E-010 |
| `03.01.05` | Satisfied | BL-AC-02 | E-009, E-010 |
| `03.03.01` | Satisfied | BL-AU-01 | E-008 |
| `03.03.02` | Satisfied | BL-AU-01 | E-008 |
| `03.03.05` | Exception | BL-AU-02 | E-020 |
| `03.04.01` | Exception | BL-CM-01 | E-016, E-017 |
| `03.04.02` | Exception | BL-CM-01 | E-016, E-017 |
| `03.04.03` | Undetermined (not tested) | BL-CM-02 | E-011 |
| `03.04.06` | Undetermined (not tested) | BL-CM-03 | E-019 |
| `03.05.03` | Exception | BL-IA-01 | E-021, E-022 |
| `03.05.07` | Satisfied | BL-IA-02 | E-024 |
| `03.06.01` | Exception | BL-IR-01 | E-018 |
| `03.06.03` | Exception | BL-IR-01 | E-018 |
| `03.08.09` | Not applicable | BL-CP-01 | E-028 |
| `03.11.02` | Satisfied | BL-RA-01 | E-013 |
| `03.13.08` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `03.13.10` | Undetermined (not tested) | BL-SC-02 | E-014 |
| `03.13.11` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `03.13.16` | Undetermined (not tested) | BL-SC-02 | E-014 |
| `03.14.01` | Exception | BL-SI-01 | E-027 |
| `03.14.06` | Exception | BL-AU-02 | E-020 |
| `03.15.01` | Satisfied | BL-PL-01 | E-025 |
| `03.15.02` | Satisfied | BL-PL-01 | E-025 |

### 4.5 NIST SP 800-53 Rev. 5

| Control | Result | Baseline control | Evidence |
|---|---|---|---|
| `AC-2` | Exception — deviation accepted | BL-AC-01, BL-AI-03 | E-001, E-006 |
| `AC-3` | Satisfied | BL-AC-02 | E-009, E-010 |
| `AC-6` | Exception — deviation accepted | BL-AC-02, BL-AI-03 | E-006, E-009, E-010 |
| `AT-2` | Satisfied | BL-AI-09 | E-002 |
| `AU-2` | Undetermined (not tested) | BL-AI-05, BL-AU-01 | E-008, E-015 |
| `AU-3` | Undetermined (not tested) | BL-AI-05, BL-AU-01 | E-008, E-015 |
| `AU-6` | Exception | BL-AU-02 | E-020 |
| `CA-8` | Awaiting attestation | BL-AI-04 | E-003 |
| `CM-2` | Exception | BL-CM-01 | E-016, E-017 |
| `CM-3` | Undetermined (not tested) | BL-AI-02, BL-CM-02 | E-011, E-023, E-026 |
| `CM-4` | Undetermined (not tested) | BL-AI-02 | E-023, E-026 |
| `CM-6` | Exception | BL-CM-01 | E-016, E-017 |
| `CM-7` | Undetermined (not tested) | BL-AI-07, BL-CM-03 | E-019, E-029 |
| `CM-8` | Undetermined (not tested) | BL-AI-01, BL-AI-07 | E-005, E-029 |
| `CP-9` | Not applicable | BL-CP-01 | E-028 |
| `CP-10` | Not applicable | BL-CP-01 | E-028 |
| `IA-2(1)` | Exception | BL-IA-01 | E-021, E-022 |
| `IA-2(2)` | Exception | BL-IA-01 | E-021, E-022 |
| `IA-5` | Exception — deviation accepted | BL-AI-03, BL-IA-02 | E-006, E-024 |
| `IR-4` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `IR-8` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `PL-1` | Satisfied | BL-PL-01 | E-025 |
| `PL-4` | Satisfied | BL-AI-09 | E-002 |
| `PM-1` | Satisfied | BL-PL-01 | E-025 |
| `PM-5` | Undetermined (not tested) | BL-AI-01, BL-AI-10 | E-005, E-012 |
| `RA-5` | Awaiting attestation | BL-AI-04, BL-RA-01 | E-003, E-013 |
| `SA-9` | Awaiting attestation | BL-AI-06 | E-007 |
| `SA-11` | Undetermined (not tested) | BL-AI-04, BL-CM-02 | E-003, E-011 |
| `SA-15` | Satisfied | BL-IA-02 | E-024 |
| `SC-8` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `SC-8(1)` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `SC-12` | Undetermined (not tested) | BL-SC-02 | E-014 |
| `SC-13` | Undetermined (not tested) | BL-SC-01 | E-030 |
| `SC-28` | Undetermined (not tested) | BL-SC-02 | E-014 |
| `SC-28(1)` | Undetermined (not tested) | BL-SC-02 | E-014 |
| `SI-2` | Exception | BL-SI-01 | E-027 |
| `SI-4` | Exception | BL-AI-05, BL-AU-02 | E-015, E-020 |
| `SI-12` | Undetermined (not tested) | BL-AI-10 | E-012 |
| `SR-3` | Awaiting attestation | BL-AI-06, BL-RA-01 | E-007, E-013 |

### 4.6 NIST AI Risk Management Framework 1.0

| Subcategory | Result | Baseline control | Evidence |
|---|---|---|---|
| `GOVERN 1.1` | Satisfied | BL-AI-09 | E-002 |
| `GOVERN 1.2` | Undetermined (not tested) | BL-AI-10 | E-012 |
| `GOVERN 1.5` | Satisfied | BL-AI-07 | E-029 |
| `GOVERN 1.6` | Undetermined (not tested) | BL-AI-01 | E-005 |
| `GOVERN 2.1` | Satisfied | BL-AI-09 | E-002 |
| `GOVERN 2.2` | Satisfied | BL-AI-09 | E-002 |
| `GOVERN 6.1` | Exception — deviation accepted | BL-AI-03, BL-AI-06 | E-006, E-007 |
| `GOVERN 6.2` | Awaiting attestation | BL-AI-06 | E-007 |
| `MANAGE 2.2` | Awaiting attestation | BL-AI-04 | E-003 |
| `MANAGE 3.1` | Exception — deviation accepted | BL-AI-03 | E-006 |
| `MANAGE 4.1` | Undetermined (not tested) | BL-AI-02, BL-AI-05 | E-015, E-023, E-026 |
| `MANAGE 4.3` | Awaiting attestation | BL-AI-08 | E-004 |
| `MAP 1.1` | Undetermined (not tested) | BL-AI-01 | E-005 |
| `MAP 1.5` | Satisfied | BL-AI-07 | E-029 |
| `MAP 2.1` | Undetermined (not tested) | BL-AI-01 | E-005 |
| `MAP 2.2` | Undetermined (not tested) | BL-AI-02 | E-023, E-026 |
| `MAP 2.3` | Undetermined (not tested) | BL-AI-10 | E-012 |
| `MAP 4.1` | Awaiting attestation | BL-AI-06 | E-007 |
| `MEASURE 2.2` | Undetermined (not tested) | BL-AI-10 | E-012 |
| `MEASURE 2.6` | Undetermined (not tested) | BL-AI-05 | E-015 |
| `MEASURE 2.7` | Awaiting attestation | BL-AI-04 | E-003 |
| `MEASURE 3.3` | Awaiting attestation | BL-AI-08 | E-004 |

### 4.7 AICPA Trust Services Criteria (SOC 2)

| Criterion | Result | Baseline control | Evidence |
|---|---|---|---|
| `A1.2` | Not applicable | BL-CP-01 | E-028 |
| `A1.3` | Not applicable | BL-CP-01 | E-028 |
| `CC1.1` | Satisfied | BL-AI-09, BL-PL-01 | E-002, E-025 |
| `CC1.4` | Satisfied | BL-AI-09 | E-002 |
| `CC2.2` | Satisfied | BL-AI-09 | E-002 |
| `CC3.2` | Undetermined (not tested) | BL-AI-01, BL-AI-07, BL-AI-10 | E-005, E-012, E-029 |
| `CC4.1` | Awaiting attestation | BL-AI-04 | E-003 |
| `CC5.3` | Satisfied | BL-PL-01 | E-025 |
| `CC6.1` | Exception | BL-AC-01, BL-AC-02, BL-AI-01, BL-AI-03, BL-IA-01, BL-IA-02 | E-001, E-005, E-006, E-009, E-010, E-021, E-022, E-024 |
| `CC6.2` | Satisfied | BL-AC-01 | E-001 |
| `CC6.3` | Exception — deviation accepted | BL-AC-01, BL-AC-02, BL-AI-03 | E-001, E-006, E-009, E-010 |
| `CC6.6` | Undetermined (not tested) | BL-CM-03 | E-019 |
| `CC6.7` | Undetermined (not tested) | BL-SC-01, BL-SC-02 | E-014, E-030 |
| `CC6.8` | Undetermined (not tested) | BL-AI-07, BL-CM-03 | E-019, E-029 |
| `CC7.1` | Exception | BL-AI-04, BL-RA-01, BL-SI-01 | E-003, E-013, E-027 |
| `CC7.2` | Exception | BL-AI-05, BL-AU-01, BL-AU-02 | E-008, E-015, E-020 |
| `CC7.3` | Exception | BL-AU-02 | E-020 |
| `CC7.4` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `CC7.5` | Exception | BL-AI-08, BL-IR-01 | E-004, E-018 |
| `CC8.1` | Exception | BL-AI-02, BL-CM-01, BL-CM-02 | E-011, E-016, E-017, E-023, E-026 |
| `CC9.2` | Awaiting attestation | BL-AI-06 | E-007 |
| `P4.1` | Undetermined (not tested) | BL-AI-10 | E-012 |

## 5. Exceptions and corrective actions

| Finding | Control | Severity | Condition | Evidence | Owner | Opened | Due |
|---|---|---|---|---|---|---|---|
| **F-001** | BL-IA-01 | high | Multi-factor authentication is enforced for privileged access | E-021, E-022 | Head of Security (Dana Reyes) | 2026-12-12 | 2027-01-11 |
| **F-002** | BL-AU-02 | moderate | Security events are reviewed on the stated cadence | E-020 | unassigned | 2026-12-12 | 2027-03-12 |
| **F-003** | BL-CM-01 | moderate | Infrastructure and application configuration is declared in source | E-016, E-017 | SRE Lead (Sam Idris) | 2026-12-12 | 2027-03-12 |
| **F-004** | BL-SI-01 | moderate | Findings are remediated within the defined window | E-027 | unassigned | 2026-12-12 | 2027-03-12 |
| **F-005** | BL-IR-01 | moderate | The incident response process has been exercised | E-018 | unassigned | 2026-12-12 | 2027-03-12 |
| **F-006** | BL-AI-03 · **deviation accepted** | high | AI provider credentials are not committed to the repository | E-006 | unassigned | 2026-12-12 | 2027-01-11 |

**F-001 — Multi-factor authentication for privileged and remote access**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.312(d); ISO/IEC 27001:2022 Annex A: A.8.5; NIST SP 800-171 Rev. 3: 03.05.03; NIST SP 800-53 Rev. 5: IA-2(1), IA-2(2); AICPA Trust Services Criteria (SOC 2): CC6.1.  
Remediation due 2027-01-11 (30 days, high severity). Owner: Head of Security (Dana Reyes).

**F-002 — Logs are reviewed and anomalies are actioned**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.308(a)(1)(ii)(D); ISO/IEC 27001:2022 Annex A: A.8.15, A.8.16; NIST SP 800-171 Rev. 3: 03.03.05, 03.14.06; NIST SP 800-53 Rev. 5: AU-6, SI-4; AICPA Trust Services Criteria (SOC 2): CC7.2, CC7.3.  
Remediation due 2027-03-12 (90 days, moderate severity). Owner: unassigned.

**F-003 — A baseline configuration exists and is version controlled**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.308(a)(8); ISO/IEC 27001:2022 Annex A: A.8.9; NIST SP 800-171 Rev. 3: 03.04.01, 03.04.02; NIST SP 800-53 Rev. 5: CM-2, CM-6; AICPA Trust Services Criteria (SOC 2): CC8.1.  
Remediation due 2027-03-12 (90 days, moderate severity). Owner: SRE Lead (Sam Idris).

**F-004 — Flaws are remediated within a defined window**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.308(a)(5)(ii)(B); ISO/IEC 27001:2022 Annex A: A.8.8; NIST SP 800-171 Rev. 3: 03.14.01; NIST SP 800-53 Rev. 5: SI-2; AICPA Trust Services Criteria (SOC 2): CC7.1.  
Remediation due 2027-03-12 (90 days, moderate severity). Owner: unassigned.

**F-005 — An incident response process exists and has been exercised**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.308(a)(6)(ii); ISO/IEC 27001:2022 Annex A: A.5.24, A.5.26; NIST SP 800-171 Rev. 3: 03.06.01, 03.06.03; NIST SP 800-53 Rev. 5: IR-4, IR-8; AICPA Trust Services Criteria (SOC 2): CC7.4, CC7.5.  
Remediation due 2027-03-12 (90 days, moderate severity). Owner: unassigned.

**F-006 — AI credentials and service accounts are scoped and owned**  
Affects ISO/IEC 27001:2022 Annex A: A.5.17; ISO/IEC 42001:2023 Annex A (AI management): A.4.5, A.10.3; NIST SP 800-53 Rev. 5: AC-2, AC-6, IA-5; NIST AI Risk Management Framework 1.0: GOVERN 6.1, MANAGE 3.1; AICPA Trust Services Criteria (SOC 2): CC6.1, CC6.3.  
Remediation due 2027-01-11 (30 days, high severity). Owner: unassigned.

### 5.1 Accepted deviations

A deviation records that a named person accepted a failing result. It does not change what the check found, and it never makes a control satisfied — the raw output is in §6.1, beside each deviation, so you can judge whether the justification covers everything the check reported.

| Check | Type | Covers | Declared by | On | Expires | Justification |
|---|---|---|---|---|---|---|
| `chk-ai-keys-not-in-source` | false-positive | src/export-to-git.php | Dana Reyes, Head of Security | 2026-12-11 | 2027-06-11 (181 days) | The matched strings are fixtures in the exporter's redaction self-test. They are syntactically valid provider keys but were never issued; the test asserts the exporter strips them before anything reaches the repository. Editing the fixtures to satisfy the check would delete the test's subject. |

## 6. Evidence index

Every status above resolves to a row here. Hashes are of the captured content at collection time, so an assessor can confirm nothing was edited afterwards.

| ID | Type | Source | Collected | SHA-256 | Supports |
|---|---|---|---|---|---|
| E-001 | attestation | `attestations/chk-access-review-recorded.json` | 2026-12-12T01:52:33 | `c0b81dd7dfa875bb…` | chk-access-review-recorded |
| E-002 | attestation | `attestations/chk-ai-acceptable-use.json` | 2026-12-12T01:52:33 | `d6c4d6b965c84b7d…` | chk-ai-acceptable-use |
| E-003 | note | `validator` | 2026-12-12T01:52:33 | `96dbb841d0c00700…` | chk-ai-adversarial-testing |
| E-004 | note | `validator` | 2026-12-12T01:52:33 | `4aa985915b4d37ea…` | chk-ai-incident-exercise |
| E-005 | command-output | `bash tools/checks/ai_inventory_present.sh` | 2026-12-12T01:52:33 | `ed3ed9962702f3c2…` | chk-ai-inventory-present |
| E-006 | command-output | `bash tools/checks/ai_keys_not_in_source.sh` | 2026-12-12T01:52:33 | `44f1623148c12796…` | chk-ai-keys-not-in-source |
| E-007 | note | `validator` | 2026-12-12T01:52:33 | `c8d52fdd20dbb752…` | chk-ai-supplier-terms |
| E-008 | command-output | `bash tools/checks/audit_logging_configured.sh` | 2026-12-12T01:52:33 | `ddf8c681cb96d942…` | chk-audit-logging-configured |
| E-009 | command-output | `bash tools/checks/authorization_enforced.sh` | 2026-12-12T01:52:33 | `4c911f5c0a881b0d…` | chk-authorization-enforced |
| E-010 | attestation | `attestations/chk-authorization-enforced.json` | 2026-12-12T01:52:33 | `f988987932445fbb…` | chk-authorization-enforced |
| E-011 | command-output | `bash tools/checks/branch_protection.sh` | 2026-12-12T01:52:34 | `b1f0ffa0aa5cb696…` | chk-branch-protection |
| E-012 | command-output | `bash tools/checks/data_provenance_recorded.sh` | 2026-12-12T01:52:34 | `9f21797d6dac57d5…` | chk-data-provenance-recorded |
| E-013 | command-output | `bash tools/checks/dependency_scan.sh` | 2026-12-12T01:52:34 | `a2c2cbe27228a723…` | chk-dependency-scan |
| E-014 | command-output | `bash tools/checks/encryption_at_rest.sh` | 2026-12-12T01:52:34 | `a92368777bb27542…` | chk-encryption-at-rest |
| E-015 | command-output | `bash tools/checks/guardrail_logging_configure…` | 2026-12-12T01:52:34 | `39dbc28a2edcc47d…` | chk-guardrail-logging-configured |
| E-016 | command-output | `bash tools/checks/iac_present.sh` | 2026-12-12T01:52:34 | `62ead25ceaab1627…` | chk-iac-present |
| E-017 | attestation | `attestations/chk-iac-present.json` | 2026-12-12T01:52:34 | `232c3ecad245fd9e…` | chk-iac-present |
| E-018 | attestation | `attestations/chk-ir-exercise-evidence.json` | 2026-12-12T01:52:34 | `f2e1b3e749076b1a…` | chk-ir-exercise-evidence |
| E-019 | command-output | `bash tools/checks/least_functionality.sh` | 2026-12-12T01:52:34 | `bd39132f3df26dce…` | chk-least-functionality |
| E-020 | attestation | `attestations/chk-log-review-cadence.json` | 2026-12-12T01:52:34 | `d5fe4336a70d57d9…` | chk-log-review-cadence |
| E-021 | command-output | `bash tools/checks/mfa_enforced.sh` | 2026-12-12T01:52:34 | `8bd3ccf6727ed392…` | chk-mfa-enforced |
| E-022 | attestation | `attestations/chk-mfa-enforced.json` | 2026-12-12T01:52:34 | `4e644d32626fdcfe…` | chk-mfa-enforced |
| E-023 | command-output | `bash tools/checks/model_registry_versioned.sh` | 2026-12-12T01:52:34 | `6a75291060913038…` | chk-model-registry-versioned |
| E-024 | command-output | `bash tools/checks/no_secrets_in_repo.sh` | 2026-12-12T01:52:35 | `ba2ba7fba7093ce6…` | chk-no-secrets-in-repo |
| E-025 | attestation | `attestations/chk-policy-approved.json` | 2026-12-12T01:52:35 | `d4b9b68e7f58ca0f…` | chk-policy-approved |
| E-026 | command-output | `bash tools/checks/prompts_version_controlled.sh` | 2026-12-12T01:52:35 | `bb2eea120a72445c…` | chk-prompts-version-controlled |
| E-027 | attestation | `attestations/chk-remediation-sla.json` | 2026-12-12T01:52:35 | `bdb336ea53dc9b6c…` | chk-remediation-sla |
| E-028 | attestation | `attestations/chk-restore-test-evidence.json` | 2026-12-12T01:52:35 | `a7cd861af07d1daa…` | chk-restore-test-evidence |
| E-029 | attestation | `attestations/chk-shadow-ai-detection.json` | 2026-12-12T01:52:35 | `2180cb8f52e7875f…` | chk-shadow-ai-detection |
| E-030 | command-output | `bash tools/checks/tls_minimum_version.sh` | 2026-12-12T01:52:35 | `0dcede5f624fb269…` | chk-tls-minimum-version |

### 6.1 Test detail

**chk-access-review-recorded** — Access was reviewed within the defined period and the outcome recorded  
Method: Examine / Interview · Controls: BL-AC-01 · Result: pass · Evidence: E-001  
Objective: Within the last review period, did an accountable owner review every account with access to the system boundary, and is the outcome — including revocations — recorded?  
Attested by Ari Orlinsky, Maintainer on 2026-12-11  

Cited: {'description': 'Review of the complete access list at the creation of the baseline-foundation organization: one owner, no other members, no outside collaborators, no deploy keys on the repository, no stale access to remove.', 'location': 'github.com/orgs/baseline-foundation/people', 'collected_on': '2026-12-11'}

**chk-ai-acceptable-use** — AI acceptable use is published, approved and acknowledged  
Method: Examine / Interview · Controls: BL-AI-09 · Result: pass · Evidence: E-002  
Objective: Is there a current, approved AI acceptable-use policy, and have the people in scope acknowledged it within the review period?  
Attested by Ari Orlinsky, Maintainer on 2026-12-11  

Cited: {'description': 'AI-USE.md version 1.0, approved 2026-12-11 by the maintainer, review period 12 months. States what assistance is used, what it may and may not be used for — explicitly not deciding a control result, writing an implementation statement, or justifying an exclusion — and that authorship by a model transfers no responsibility.', 'location': 'AI-USE.md', 'collected_on': '2026-12-11'}, {'description': 'Everyone in scope has seen it: commit rights are held by one person, the author and approver of the document.', 'collected_on': '2026-12-11'}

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
Method: Test · Controls: BL-AI-03, BL-IA-02 · Result: fail · Evidence: E-006  
Objective: No match, ignoring case, in the committed and staged content of tracked files, for: an sk- key (including sk-proj-, sk-svcacct- and sk-ant-); a Google AIza key; or a quoted value of 12 or more characters assigned to OPENAI_, ANTHROPIC_, COHERE_, MISTRAL_, HUGGINGFACE_, GEMINI_ or GROQ_API_KEY. A match is excused only when the matched text is itself a placeholder (EXAMPLE, PLACEHOLDER, CHANGEME, REDACTED, xxx). Not matched: unquoted values assigned to those names, and other providers' key shapes. Not searched: binary files, UTF-16 and other non-UTF-8 encodings, submodules, untracked files, history before the current index, lock, sum, minified and map files, attestations/, evidence/ and declared output paths. Inconclusive when git cannot list or search the files, or when no tracked file is in scope.  
Deviation (false-positive, accepted): The matched strings are fixtures in the exporter's redaction self-test. They are syntactically valid provider keys but were never issued; the test asserts the exporter strips them before anything reaches the repository. Editing the fixtures to satisfy the check would delete the test's subject.  
Covers src/export-to-git.php. Declared by Dana Reyes, Head of Security on 2026-12-11, expires 2027-06-11.  

```
$ bash "$BASELINE_HOME/tools/checks/ai_keys_not_in_source.sh"  (exit 1)
243:          "stdout": "12:        'sk-<redacted>',\n13:        'OPENAI_API_KEY = \"sk-<redacted>\"',\nFAIL: 1 file(s) contain an AI provider credential",
465:12:        'sk-<redacted>',
466:13:        'OPENAI_API_KEY = "sk-<redacted>"',
FAIL: 2 file(s) contain an AI provider credential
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
Attested by Ari Orlinsky, Maintainer on 2026-12-11  
_This test could not be executed here, and no out-of-band collection is recorded. The result below comes from a signed attestation, not from a test — the command output states why the test could not run._  

```
$ bash "$BASELINE_HOME/tools/checks/authorization_enforced.sh"  (exit 2)
INCONCLUSIVE: no policy artifact found, so this check cannot establish that
authorization is enforced rather than merely mentioned.

Authorization calls appear here — a reviewer can confirm in a minute whether these
sit on the request path or are incidental:
  registry/blr-baseline-foundation/artifact.json:345:          "stdout": "INCONCLUSIVE: no policy artifact found, so this check cannot establish that\nauthorizati
```

Cited: {'description': 'GitHub organization and repository permission model. The baseline-foundation organization has one owner and no other members or outside collaborators; push to the default branch requires org membership with write access, which is granted by role rather than by convention.', 'location': 'github.com/orgs/baseline-foundation/people', 'collected_on': '2026-12-11'}

**chk-branch-protection** — The default branch requires review before merge  
Method: Test · Controls: BL-CM-02 · Result: inconclusive · Evidence: E-011  
Objective: Default branch requires at least one approving review and blocks direct pushes. Reports inconclusive when the host API is unreachable.  

```
$ bash "$BASELINE_HOME/tools/checks/branch_protection.sh"  (exit 2)
INCONCLUSIVE: host API unreachable
```

**chk-data-provenance-recorded** — Training and fine-tuning data provenance is recorded  
Method: Test · Controls: BL-AI-10 · Result: inconclusive · Evidence: E-012  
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
Method: Test · Controls: BL-RA-01 · Result: pass · Evidence: E-013  
Objective: A lockfile is tracked and a scan report dated within 30 days exists at evidence/dependency-scan.json.  

```
$ bash "$BASELINE_HOME/tools/checks/dependency_scan.sh"  (exit 0)
PASS: no dependency manifest, no remotely loaded script or stylesheet, no vendored
library and no native project file. Nothing third-party enters this system, so
there is no component inventory to pin and no transitive surface to scan.
```

**chk-encryption-at-rest** — Stored data is declared encrypted  
Method: Test · Controls: BL-SC-02 · Result: inconclusive · Evidence: E-014  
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
Method: Test · Controls: BL-AI-05 · Result: inconclusive · Evidence: E-015  
Objective: A tracked guardrail, filter or moderation path that records its verdict, the input reference and the decision reason.  

```
$ bash "$BASELINE_HOME/tools/checks/guardrail_logging_configured.sh"  (exit 2)
INCONCLUSIVE: no AI client library found in tracked source, so this check has
nothing to inspect. If the system genuinely uses no model or AI service, scope the
control out in baseline-scope.json under not_applicable, with a justification — a
check cannot make that call for you.
```

**chk-iac-present** — Infrastructure and application configuration is declared in source  
Method: Examine / Interview (test not executable) · Controls: BL-CM-01 · Result: fail · Evidence: E-016, E-017  
Objective: At least one tracked declarative configuration file (Terraform, Kubernetes manifest, Compose, Ansible, CloudFormation, Helm).  
Attested by Ari Orlinsky, Maintainer on 2026-12-11  
_This test could not be executed here, and no out-of-band collection is recorded. The result below comes from a signed attestation, not from a test — the command output states why the test could not run._  

```
$ bash "$BASELINE_HOME/tools/checks/iac_present.sh"  (exit 2)
INCONCLUSIVE: no declaration of how this system is built or provisioned is tracked here.

CI definitions exist but none of them deploys anything — they build or test only,
so they describe the pipeline rather than the running system:
  .github/workflows/self-validate.yml
  .github/workflows/upstream-check.yml
```

Cited: {'description': "The published site is deployed by hand: the repository tree is zipped, uploaded through the hosting control panel's file manager and extracted over the document root. No file in version control declares that procedure or the hosting account's configuration.", 'location': 'DEPLOY.md', 'collected_on': '2026-12-11'}, {'description': 'The two CI workflows run the self-test, the validator and OSCAL validation. Neither deploys anything, so neither declares the running system.', 'location': '.github/workflows/', 'collected_on': '2026-12-11'}

**chk-ir-exercise-evidence** — The incident response process has been exercised  
Method: Examine / Interview · Controls: BL-IR-01 · Result: fail · Evidence: E-018  
Objective: Within the last twelve months, was the incident response process exercised or invoked, and were lessons recorded and assigned?  
Attested by Ari Orlinsky, Maintainer on 2026-12-11  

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
Attested by Ari Orlinsky, Maintainer on 2026-12-11  

Cited: {'description': 'GitHub retains an organization audit log and the full Actions run history, so the events exist and are reviewable. No cadence for reviewing them is defined, no review has been performed, and no anomaly-handling process exists.', 'location': 'github.com/organizations/baseline-foundation/settings/audit-log', 'collected_on': '2026-12-11'}

**chk-mfa-enforced** — Multi-factor authentication is enforced for privileged access  
Method: Examine / Interview (test not executable) · Controls: BL-IA-01 · Result: fail · Evidence: E-021, E-022  
Objective: The identity provider or code-hosting organization reports MFA required for all members. Inconclusive when the provider cannot be queried.  
Attested by Ari Orlinsky, Maintainer on 2026-12-11  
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
Objective: No match, ignoring case, in the committed and staged content of tracked files, for: a private key header of any type (including PKCS#8, encrypted and PGP); an AWS access key id; or a quoted value of 16 or more letters, digits or / + = _ - assigned with = or : to a name containing password, passwd, secret, api_key, apikey or token. A match is excused only when the matched text is itself a placeholder (EXAMPLE, PLACEHOLDER, CHANGEME). Not matched: unquoted values, values containing other symbols, and other providers' token shapes. Not searched: binary files, UTF-16 and other non-UTF-8 encodings, submodules, untracked files, history before the current index, lock, sum, minified and map files, attestations/, evidence/ and declared output paths. Inconclusive when git cannot list or search the files, or when no tracked file is in scope.  

```
$ bash "$BASELINE_HOME/tools/checks/no_secrets_in_repo.sh"  (exit 0)
PASS: no candidate secrets in 152 tracked files
```

**chk-policy-approved** — Policy is current and approved by the accountable role  
Method: Examine / Interview · Controls: BL-PL-01 · Result: pass · Evidence: E-025  
Objective: Is each policy in scope within its review period and approved by the named accountable role — and for generated policy, did that role review the generated text rather than only the request to generate it?  
Attested by Ari Orlinsky, Maintainer on 2026-12-11  

Cited: {'description': "SECURITY.md — vulnerability reporting and the project's position that a false pass is its most serious defect class. Current, in version control, approved by the maintainer.", 'location': 'SECURITY.md', 'collected_on': '2026-12-11'}, {'description': 'CONTRIBUTING.md — how changes are proposed and what a crosswalk correction must carry.', 'location': 'CONTRIBUTING.md', 'collected_on': '2026-12-11'}, {'description': 'AI-USE.md version 1.0 — AI acceptable use, approved 2026-12-11, review period 12 months.', 'location': 'AI-USE.md', 'collected_on': '2026-12-11'}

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
Attested by Ari Orlinsky, Maintainer on 2026-12-11  

Cited: {'description': 'Three Dependabot pull requests opened and merged the same day, 2026-12-11, closing a Node 20 deprecation across three actions.', 'location': 'github.com/baseline-foundation/baseline/pulls?q=is:pr+is:merged', 'collected_on': '2026-12-11'}, {'description': 'Nine defects reported from the first external run were fixed and released as 0.4.0 the same day.', 'location': 'CHANGELOG.md', 'collected_on': '2026-12-11'}

**chk-restore-test-evidence** — A restoration from backup has been tested and evidenced  
Method: Examine / Interview · Controls: BL-CP-01 · Result: fail · Evidence: E-028  
Objective: Within the last twelve months, was data restored from backup into a usable state, and does the record show what was restored, by whom, and how success was confirmed?  
Attested by Ari Orlinsky, Maintainer on 2026-12-11  

Cited: {'description': 'No restore has been performed or verified. The repository exists on GitHub and in local clones, which is redundancy, not a tested recovery: nobody has rebuilt the published site or the repository from a backup and confirmed the result works.', 'collected_on': '2026-12-11'}

**chk-shadow-ai-detection** — Unsanctioned AI use is actively looked for  
Method: Examine / Interview · Controls: BL-AI-07 · Result: pass · Evidence: E-029  
Objective: In the last period, did someone actively look for AI tools in use outside the inventory — egress, SSO, expense or endpoint signals — and was anything found reconciled?  
Attested by Ari Orlinsky, Maintainer on 2026-12-11  

Cited: {'description': "AI-USE.md version 1.0 section 1 declares the AI assistance used to build this project — Anthropic's Claude, used interactively by the maintainer. The use is known, disclosed and sanctioned, which is the opposite of shadow.", 'location': 'AI-USE.md', 'collected_on': '2026-12-11'}, {'description': 'Complete list of people with commit rights: one, the maintainer, who is the person making this attestation.', 'location': 'github.com/orgs/baseline-foundation/people', 'collected_on': '2026-12-11'}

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

## Appendix B. Machine-readable package

The same run is published as OSCAL 1.2.3:

- `system-security-plan.json`
- `assessment-plan.json`
- `assessment-results.json`
- `plan-of-action-and-milestones.json`

Frameworks with no published OSCAL catalog — ISO/IEC 27001, SOC 2, the HIPAA Security Rule — are carried as properties on each finding rather than invented into control identifiers they do not have. The Baseline artifact remains the complete record.

## Appendix C. Limitations

- Per-standard results describe control coverage evidenced by this run. They are not a statement of compliance with any standard, and the crosswalk they rest on is marked 'seed'.
- Coverage is **point-in-time**. A point-in-time record says nothing about the period before or after it; period-of-coverage reporting requires a run history.
- Automated tests establish the state of code and configuration at the commit named in §1. They do not establish operating effectiveness over time, which requires sampling across a period.
- Judgment items were decided by the named attester, not by this program. Their sufficiency is a matter for the reviewer in §7.
- A check reports an exit code, not a list of findings, so this record cannot verify that a deviation covers exactly what the check reported and nothing more. §5.1 and §6.1 give both halves; the comparison is the reviewer's.
- This is an **Attested** record. Execution and reporting were controlled by the assessed organization and carry no independence claim.
