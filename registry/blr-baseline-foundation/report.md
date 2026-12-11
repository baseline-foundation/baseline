# Assessment report — thebaselinefoundation.org

Baseline Protocol 0.1.0 · crosswalk 0.2.0 (seed) · validator 0.4.0

## 1. Scope and basis of assessment

| | |
|---|---|
| Subject | thebaselinefoundation.org |
| Boundary | This repository: the published site, the specification, the crosswalk, the check registry and the reference tooling. |
| Repository | — |
| Commit assessed | `unknown` |
| Coverage | point-in-time as at 2026-12-11 |
| Executed by | self-hosted |
| Verification tier | attested |
| Run | 2026-12-11T15:14:22+00:00 → 2026-12-11T15:14:22+00:00 |

**Independence.** Execution and reporting were controlled by the assessed organization. This record supports the Attested tier only and carries no independence claim.

_No component inventory supplied. Add `baseline-scope.json` to the assessed repository to record what the boundary contains._

## 2. Summary of results

| Result | Controls |
|---|---|
| Exception | 3 |
| Partially satisfied | 1 |
| Undetermined (not tested) | 8 |
| Awaiting attestation | 11 |
| Not applicable | 1 |
| Satisfied | 2 |
| **Total** | **26** |

**4 exception(s)** are listed in §5 with remediation dates.

### 2.1 Coverage by framework

| Framework | References touched | Satisfied | Exceptions | Not tested |
|---|---|---|---|---|
| HIPAA Security Rule, 45 CFR Part 164 Subpart C | 18 | 0 | 2 | 16 |
| ISO/IEC 27001:2022 Annex A | 27 | 0 | 4 | 23 |
| ISO/IEC 42001:2023 Annex A (AI management) | 20 | 1 | 5 | 14 |
| NIST SP 800-171 Rev. 3 | 24 | 0 | 3 | 21 |
| NIST SP 800-53 Rev. 5 | 39 | 0 | 8 | 31 |
| NIST AI Risk Management Framework 1.0 | 22 | 2 | 5 | 15 |
| AICPA Trust Services Criteria (SOC 2) | 22 | 0 | 5 | 17 |

> Coverage is not compliance. These counts describe the control references this assessment reached, not an opinion on the framework as a whole.

## 3. Control-by-control results

Baseline control identifiers. Each framework's own numbering follows in §4.

| Control | Implementation | Result | Method | Evidence |
|---|---|---|---|---|
| **BL-AC-01** — Account lifecycle is managed and evidenced | — not stated | Awaiting attestation | Examine / Interview | E-001 |
| **BL-AC-02** — Access is enforced by policy, not convention | — not stated | Undetermined (not tested) | Test | E-009 |
| **BL-IA-01** — Multi-factor authentication for privileged and remote access | — not stated | Undetermined (not tested) | Test | E-019 |
| **BL-IA-02** — Secrets are not stored in source | — not stated | Undetermined (not tested) | Test | E-021 |
| **BL-AU-01** — Security-relevant events are logged with sufficient content | — not stated | Exception | Test | E-008 |
| **BL-AU-02** — Logs are reviewed and anomalies are actioned | — not stated | Awaiting attestation | Examine / Interview | E-018 |
| **BL-CM-01** — A baseline configuration exists and is version controlled | — not stated | Undetermined (not tested) | Test | E-015 |
| **BL-CM-02** — Changes are reviewed before they reach production | — not stated | Undetermined (not tested) | Test | E-010 |
| **BL-CM-03** — Least functionality — unused services and ports are off | — not stated | Undetermined (not tested) | Test | E-017 |
| **BL-SC-01** — Data in transit is encrypted with current protocols | — not stated | Undetermined (not tested) | Test | E-027 |
| **BL-SC-02** — Data at rest is encrypted | — not stated | Undetermined (not tested) | Test | E-013 |
| **BL-RA-01** — Dependencies are scanned and known vulnerabilities are tracked | — not stated | Exception | Test | E-012 |
| **BL-SI-01** — Flaws are remediated within a defined window | — not stated | Awaiting attestation | Examine / Interview | E-024 |
| **BL-CP-01** — Backups exist and restoration has been tested | — not stated | Awaiting attestation | Examine / Interview | E-025 |
| **BL-IR-01** — An incident response process exists and has been exercised | — not stated | Awaiting attestation | Examine / Interview | E-016 |
| **BL-PL-01** — Policy exists, is current, and is approved by an accountable role | — not stated | Awaiting attestation | Examine / Interview | E-022 |
| **BL-AI-01** — AI systems and agents are inventoried | — not stated | Exception | Test | E-005 |
| **BL-AI-02** — Model, prompt and configuration changes are version controlled | — not stated | Partially satisfied | Test | E-020, E-023 |
| **BL-AI-03** — AI credentials and service accounts are scoped and owned | — not stated | Satisfied | Test | E-006 |
| **BL-AI-04** — Adversarial and red-team testing is performed and recorded | — not stated | Awaiting attestation | Examine / Interview | E-003 |
| **BL-AI-05** — Guardrail decisions are logged and reviewable | — not stated | Satisfied | Test | E-014 |
| **BL-AI-06** — AI suppliers are classified and contracted | — not stated | Awaiting attestation | Examine / Interview | E-007 |
| **BL-AI-07** — Unsanctioned AI use is detected | — not stated | Awaiting attestation | Examine / Interview | E-026 |
| **BL-AI-08** — AI incident scenarios have been exercised | — not stated | Awaiting attestation | Examine / Interview | E-004 |
| **BL-AI-09** — AI acceptable use is governed and understood | — not stated | Awaiting attestation | Examine / Interview | E-002 |
| **BL-AI-10** — Training and fine-tuning data provenance is recorded | not applicable | Not applicable | Test | E-011 |


### 3.1 Implementation statements

_None recorded. Add an `implementation` block to `baseline-scope.json`: an assessor needs to know how a control is implemented and who owns it, not only that a test passed._

### 3.2 Statement and evidence coverage

| | Controls |
|---|---|
| Stated **and** evidenced | — |
| Stated, not yet evidenced | — |
| Evidenced, no statement | BL-AI-01, BL-AI-02, BL-AI-03, BL-AI-05, BL-AU-01, BL-RA-01 |
| Neither | BL-AC-01, BL-AC-02, BL-AI-04, BL-AI-06, BL-AI-07, BL-AI-08, BL-AI-09, BL-AU-02, BL-CM-01, BL-CM-02, BL-CM-03, BL-CP-01, BL-IA-01, BL-IA-02, BL-IR-01, BL-PL-01, BL-SC-01, BL-SC-02, BL-SI-01 |
| Not applicable | BL-AI-10 |

An assertion with no evidence and evidence with no assertion are both incomplete, and they fail differently: the first is unverified, the second is unexplained.

## 4. Results in each framework's own numbering

The same evidence, pivoted onto the reference numbers an assessor works from.

### 4.1 HIPAA Security Rule, 45 CFR Part 164 Subpart C

| Section | Result | Baseline control | Evidence |
|---|---|---|---|
| `164.308(a)(1)(ii)(A)` | Exception | BL-RA-01 | E-012 |
| `164.308(a)(1)(ii)(D)` | Awaiting attestation | BL-AU-02 | E-018 |
| `164.308(a)(3)` | Awaiting attestation | BL-AC-01 | E-001 |
| `164.308(a)(4)` | Awaiting attestation | BL-AC-01 | E-001 |
| `164.308(a)(5)(ii)(B)` | Undetermined (not tested) | BL-CM-03, BL-SI-01 | E-017, E-024 |
| `164.308(a)(5)(ii)(D)` | Undetermined (not tested) | BL-IA-02 | E-021 |
| `164.308(a)(6)(ii)` | Awaiting attestation | BL-IR-01 | E-016 |
| `164.308(a)(7)(ii)(A)` | Awaiting attestation | BL-CP-01 | E-025 |
| `164.308(a)(7)(ii)(D)` | Awaiting attestation | BL-CP-01 | E-025 |
| `164.308(a)(8)` | Undetermined (not tested) | BL-CM-01, BL-CM-02 | E-010, E-015 |
| `164.312(a)(1)` | Undetermined (not tested) | BL-AC-02 | E-009 |
| `164.312(a)(2)(iv)` | Undetermined (not tested) | BL-SC-02 | E-013 |
| `164.312(b)` | Exception | BL-AU-01 | E-008 |
| `164.312(d)` | Undetermined (not tested) | BL-IA-01 | E-019 |
| `164.312(e)(1)` | Undetermined (not tested) | BL-SC-01 | E-027 |
| `164.312(e)(2)(ii)` | Undetermined (not tested) | BL-SC-01 | E-027 |
| `164.316(a)` | Awaiting attestation | BL-PL-01 | E-022 |
| `164.316(b)(1)` | Awaiting attestation | BL-PL-01 | E-022 |

### 4.2 ISO/IEC 27001:2022 Annex A

| Control | Result | Baseline control | Evidence |
|---|---|---|---|
| `A.5.1` | Awaiting attestation | BL-AI-09, BL-PL-01 | E-002, E-022 |
| `A.5.9` | Exception | BL-AI-01 | E-005 |
| `A.5.15` | Undetermined (not tested) | BL-AC-02 | E-009 |
| `A.5.16` | Awaiting attestation | BL-AC-01 | E-001 |
| `A.5.17` | Undetermined (not tested) | BL-AI-03, BL-IA-02 | E-006, E-021 |
| `A.5.18` | Awaiting attestation | BL-AC-01 | E-001 |
| `A.5.19` | Awaiting attestation | BL-AI-06 | E-007 |
| `A.5.21` | Awaiting attestation | BL-AI-06 | E-007 |
| `A.5.24` | Awaiting attestation | BL-AI-08, BL-IR-01 | E-004, E-016 |
| `A.5.26` | Awaiting attestation | BL-AI-08, BL-IR-01 | E-004, E-016 |
| `A.5.29` | Awaiting attestation | BL-CP-01 | E-025 |
| `A.5.34` | Not applicable | BL-AI-10 | E-011 |
| `A.5.37` | Awaiting attestation | BL-PL-01 | E-022 |
| `A.6.3` | Awaiting attestation | BL-AI-09 | E-002 |
| `A.8.2` | Undetermined (not tested) | BL-AC-02 | E-009 |
| `A.8.3` | Undetermined (not tested) | BL-AC-02 | E-009 |
| `A.8.5` | Undetermined (not tested) | BL-IA-01 | E-019 |
| `A.8.8` | Exception | BL-AI-04, BL-RA-01, BL-SI-01 | E-003, E-012, E-024 |
| `A.8.9` | Undetermined (not tested) | BL-CM-01 | E-015 |
| `A.8.12` | Not applicable | BL-AI-10 | E-011 |
| `A.8.13` | Awaiting attestation | BL-CP-01 | E-025 |
| `A.8.15` | Exception | BL-AI-05, BL-AU-01, BL-AU-02 | E-008, E-014, E-018 |
| `A.8.16` | Awaiting attestation | BL-AI-05, BL-AU-02 | E-014, E-018 |
| `A.8.19` | Undetermined (not tested) | BL-AI-07, BL-CM-03 | E-017, E-026 |
| `A.8.24` | Undetermined (not tested) | BL-IA-02, BL-SC-01, BL-SC-02 | E-013, E-021, E-027 |
| `A.8.29` | Undetermined (not tested) | BL-AI-04, BL-CM-02 | E-003, E-010 |
| `A.8.32` | Partially satisfied | BL-AI-02, BL-CM-02 | E-010, E-020, E-023 |

### 4.3 ISO/IEC 42001:2023 Annex A (AI management)

| Control | Result | Baseline control | Evidence |
|---|---|---|---|
| `A.2.2` | Awaiting attestation | BL-AI-09 | E-002 |
| `A.2.3` | Awaiting attestation | BL-AI-09 | E-002 |
| `A.3.2` | Awaiting attestation | BL-AI-09 | E-002 |
| `A.4.2` | Exception | BL-AI-01 | E-005 |
| `A.4.5` | Satisfied | BL-AI-03 | E-006 |
| `A.4.6` | Awaiting attestation | BL-AI-09 | E-002 |
| `A.6.2.3` | Partially satisfied | BL-AI-02 | E-020, E-023 |
| `A.6.2.4` | Awaiting attestation | BL-AI-04 | E-003 |
| `A.6.2.5` | Partially satisfied | BL-AI-02 | E-020, E-023 |
| `A.6.2.6` | Partially satisfied | BL-AI-02, BL-AI-05, BL-AI-08 | E-004, E-014, E-020, E-023 |
| `A.6.2.7` | Exception | BL-AI-01 | E-005 |
| `A.6.2.8` | Not applicable | BL-AI-10 | E-011 |
| `A.7.3` | Not applicable | BL-AI-10 | E-011 |
| `A.7.4` | Not applicable | BL-AI-10 | E-011 |
| `A.7.5` | Not applicable | BL-AI-10 | E-011 |
| `A.8.4` | Awaiting attestation | BL-AI-05, BL-AI-08 | E-004, E-014 |
| `A.9.2` | Awaiting attestation | BL-AI-07 | E-026 |
| `A.9.4` | Awaiting attestation | BL-AI-07 | E-026 |
| `A.10.2` | Awaiting attestation | BL-AI-06 | E-007 |
| `A.10.3` | Awaiting attestation | BL-AI-03, BL-AI-06 | E-006, E-007 |

### 4.4 NIST SP 800-171 Rev. 3

| Requirement | Result | Baseline control | Evidence |
|---|---|---|---|
| `03.01.01` | Awaiting attestation | BL-AC-01 | E-001 |
| `03.01.02` | Undetermined (not tested) | BL-AC-02 | E-009 |
| `03.01.05` | Undetermined (not tested) | BL-AC-02 | E-009 |
| `03.03.01` | Exception | BL-AU-01 | E-008 |
| `03.03.02` | Exception | BL-AU-01 | E-008 |
| `03.03.05` | Awaiting attestation | BL-AU-02 | E-018 |
| `03.04.01` | Undetermined (not tested) | BL-CM-01 | E-015 |
| `03.04.02` | Undetermined (not tested) | BL-CM-01 | E-015 |
| `03.04.03` | Undetermined (not tested) | BL-CM-02 | E-010 |
| `03.04.06` | Undetermined (not tested) | BL-CM-03 | E-017 |
| `03.05.03` | Undetermined (not tested) | BL-IA-01 | E-019 |
| `03.05.07` | Undetermined (not tested) | BL-IA-02 | E-021 |
| `03.06.01` | Awaiting attestation | BL-IR-01 | E-016 |
| `03.06.03` | Awaiting attestation | BL-IR-01 | E-016 |
| `03.08.09` | Awaiting attestation | BL-CP-01 | E-025 |
| `03.11.02` | Exception | BL-RA-01 | E-012 |
| `03.13.08` | Undetermined (not tested) | BL-SC-01 | E-027 |
| `03.13.10` | Undetermined (not tested) | BL-SC-02 | E-013 |
| `03.13.11` | Undetermined (not tested) | BL-SC-01 | E-027 |
| `03.13.16` | Undetermined (not tested) | BL-SC-02 | E-013 |
| `03.14.01` | Awaiting attestation | BL-SI-01 | E-024 |
| `03.14.06` | Awaiting attestation | BL-AU-02 | E-018 |
| `03.15.01` | Awaiting attestation | BL-PL-01 | E-022 |
| `03.15.02` | Awaiting attestation | BL-PL-01 | E-022 |

### 4.5 NIST SP 800-53 Rev. 5

| Control | Result | Baseline control | Evidence |
|---|---|---|---|
| `AC-2` | Awaiting attestation | BL-AC-01, BL-AI-03 | E-001, E-006 |
| `AC-3` | Undetermined (not tested) | BL-AC-02 | E-009 |
| `AC-6` | Undetermined (not tested) | BL-AC-02, BL-AI-03 | E-006, E-009 |
| `AT-2` | Awaiting attestation | BL-AI-09 | E-002 |
| `AU-2` | Exception | BL-AI-05, BL-AU-01 | E-008, E-014 |
| `AU-3` | Exception | BL-AI-05, BL-AU-01 | E-008, E-014 |
| `AU-6` | Awaiting attestation | BL-AU-02 | E-018 |
| `CA-8` | Awaiting attestation | BL-AI-04 | E-003 |
| `CM-2` | Undetermined (not tested) | BL-CM-01 | E-015 |
| `CM-3` | Partially satisfied | BL-AI-02, BL-CM-02 | E-010, E-020, E-023 |
| `CM-4` | Partially satisfied | BL-AI-02 | E-020, E-023 |
| `CM-6` | Undetermined (not tested) | BL-CM-01 | E-015 |
| `CM-7` | Undetermined (not tested) | BL-AI-07, BL-CM-03 | E-017, E-026 |
| `CM-8` | Exception | BL-AI-01, BL-AI-07 | E-005, E-026 |
| `CP-9` | Awaiting attestation | BL-CP-01 | E-025 |
| `CP-10` | Awaiting attestation | BL-CP-01 | E-025 |
| `IA-2(1)` | Undetermined (not tested) | BL-IA-01 | E-019 |
| `IA-2(2)` | Undetermined (not tested) | BL-IA-01 | E-019 |
| `IA-5` | Undetermined (not tested) | BL-AI-03, BL-IA-02 | E-006, E-021 |
| `IR-4` | Awaiting attestation | BL-AI-08, BL-IR-01 | E-004, E-016 |
| `IR-8` | Awaiting attestation | BL-AI-08, BL-IR-01 | E-004, E-016 |
| `PL-1` | Awaiting attestation | BL-PL-01 | E-022 |
| `PL-4` | Awaiting attestation | BL-AI-09 | E-002 |
| `PM-1` | Awaiting attestation | BL-PL-01 | E-022 |
| `PM-5` | Exception | BL-AI-01, BL-AI-10 | E-005, E-011 |
| `RA-5` | Exception | BL-AI-04, BL-RA-01 | E-003, E-012 |
| `SA-9` | Awaiting attestation | BL-AI-06 | E-007 |
| `SA-11` | Undetermined (not tested) | BL-AI-04, BL-CM-02 | E-003, E-010 |
| `SA-15` | Undetermined (not tested) | BL-IA-02 | E-021 |
| `SC-8` | Undetermined (not tested) | BL-SC-01 | E-027 |
| `SC-8(1)` | Undetermined (not tested) | BL-SC-01 | E-027 |
| `SC-12` | Undetermined (not tested) | BL-SC-02 | E-013 |
| `SC-13` | Undetermined (not tested) | BL-SC-01 | E-027 |
| `SC-28` | Undetermined (not tested) | BL-SC-02 | E-013 |
| `SC-28(1)` | Undetermined (not tested) | BL-SC-02 | E-013 |
| `SI-2` | Awaiting attestation | BL-SI-01 | E-024 |
| `SI-4` | Awaiting attestation | BL-AI-05, BL-AU-02 | E-014, E-018 |
| `SI-12` | Not applicable | BL-AI-10 | E-011 |
| `SR-3` | Exception | BL-AI-06, BL-RA-01 | E-007, E-012 |

### 4.6 NIST AI Risk Management Framework 1.0

| Subcategory | Result | Baseline control | Evidence |
|---|---|---|---|
| `GOVERN 1.1` | Awaiting attestation | BL-AI-09 | E-002 |
| `GOVERN 1.2` | Not applicable | BL-AI-10 | E-011 |
| `GOVERN 1.5` | Awaiting attestation | BL-AI-07 | E-026 |
| `GOVERN 1.6` | Exception | BL-AI-01 | E-005 |
| `GOVERN 2.1` | Awaiting attestation | BL-AI-09 | E-002 |
| `GOVERN 2.2` | Awaiting attestation | BL-AI-09 | E-002 |
| `GOVERN 6.1` | Awaiting attestation | BL-AI-03, BL-AI-06 | E-006, E-007 |
| `GOVERN 6.2` | Awaiting attestation | BL-AI-06 | E-007 |
| `MANAGE 2.2` | Awaiting attestation | BL-AI-04 | E-003 |
| `MANAGE 3.1` | Satisfied | BL-AI-03 | E-006 |
| `MANAGE 4.1` | Partially satisfied | BL-AI-02, BL-AI-05 | E-014, E-020, E-023 |
| `MANAGE 4.3` | Awaiting attestation | BL-AI-08 | E-004 |
| `MAP 1.1` | Exception | BL-AI-01 | E-005 |
| `MAP 1.5` | Awaiting attestation | BL-AI-07 | E-026 |
| `MAP 2.1` | Exception | BL-AI-01 | E-005 |
| `MAP 2.2` | Partially satisfied | BL-AI-02 | E-020, E-023 |
| `MAP 2.3` | Not applicable | BL-AI-10 | E-011 |
| `MAP 4.1` | Awaiting attestation | BL-AI-06 | E-007 |
| `MEASURE 2.2` | Not applicable | BL-AI-10 | E-011 |
| `MEASURE 2.6` | Satisfied | BL-AI-05 | E-014 |
| `MEASURE 2.7` | Awaiting attestation | BL-AI-04 | E-003 |
| `MEASURE 3.3` | Awaiting attestation | BL-AI-08 | E-004 |

### 4.7 AICPA Trust Services Criteria (SOC 2)

| Criterion | Result | Baseline control | Evidence |
|---|---|---|---|
| `A1.2` | Awaiting attestation | BL-CP-01 | E-025 |
| `A1.3` | Awaiting attestation | BL-CP-01 | E-025 |
| `CC1.1` | Awaiting attestation | BL-AI-09, BL-PL-01 | E-002, E-022 |
| `CC1.4` | Awaiting attestation | BL-AI-09 | E-002 |
| `CC2.2` | Awaiting attestation | BL-AI-09 | E-002 |
| `CC3.2` | Exception | BL-AI-01, BL-AI-07, BL-AI-10 | E-005, E-011, E-026 |
| `CC4.1` | Awaiting attestation | BL-AI-04 | E-003 |
| `CC5.3` | Awaiting attestation | BL-PL-01 | E-022 |
| `CC6.1` | Exception | BL-AC-01, BL-AC-02, BL-AI-01, BL-AI-03, BL-IA-01, BL-IA-02 | E-001, E-005, E-006, E-009, E-019, E-021 |
| `CC6.2` | Awaiting attestation | BL-AC-01 | E-001 |
| `CC6.3` | Undetermined (not tested) | BL-AC-01, BL-AC-02, BL-AI-03 | E-001, E-006, E-009 |
| `CC6.6` | Undetermined (not tested) | BL-CM-03 | E-017 |
| `CC6.7` | Undetermined (not tested) | BL-SC-01, BL-SC-02 | E-013, E-027 |
| `CC6.8` | Undetermined (not tested) | BL-AI-07, BL-CM-03 | E-017, E-026 |
| `CC7.1` | Exception | BL-AI-04, BL-RA-01, BL-SI-01 | E-003, E-012, E-024 |
| `CC7.2` | Exception | BL-AI-05, BL-AU-01, BL-AU-02 | E-008, E-014, E-018 |
| `CC7.3` | Awaiting attestation | BL-AU-02 | E-018 |
| `CC7.4` | Awaiting attestation | BL-AI-08, BL-IR-01 | E-004, E-016 |
| `CC7.5` | Awaiting attestation | BL-AI-08, BL-IR-01 | E-004, E-016 |
| `CC8.1` | Partially satisfied | BL-AI-02, BL-CM-01, BL-CM-02 | E-010, E-015, E-020, E-023 |
| `CC9.2` | Awaiting attestation | BL-AI-06 | E-007 |
| `P4.1` | Not applicable | BL-AI-10 | E-011 |

## 5. Exceptions and corrective actions

| Finding | Control | Severity | Condition | Evidence | Owner | Opened | Due |
|---|---|---|---|---|---|---|---|
| **F-001** | BL-AU-01 | moderate | Security-relevant events are logged with actor, action, object and time | E-008 | unassigned | 2026-12-11 | 2027-03-11 |
| **F-002** | BL-RA-01 | high | Dependencies are inventoried and scanned for known vulnerabilities | E-012 | unassigned | 2026-12-11 | 2027-01-10 |
| **F-003** | BL-AI-01 | high | An AI system and agent inventory is maintained in source | E-005 | unassigned | 2026-12-11 | 2027-01-10 |
| **F-004** | BL-AI-02 | high | Models are registered with version, data reference and approval | E-020 | unassigned | 2026-12-11 | 2027-01-10 |

**F-001 — Security-relevant events are logged with sufficient content**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.312(b); ISO/IEC 27001:2022 Annex A: A.8.15; NIST SP 800-171 Rev. 3: 03.03.01, 03.03.02; NIST SP 800-53 Rev. 5: AU-2, AU-3; AICPA Trust Services Criteria (SOC 2): CC7.2.  
Remediation due 2027-03-11 (90 days, moderate severity). Owner: unassigned.

**F-002 — Dependencies are scanned and known vulnerabilities are tracked**  
Affects HIPAA Security Rule, 45 CFR Part 164 Subpart C: 164.308(a)(1)(ii)(A); ISO/IEC 27001:2022 Annex A: A.8.8; NIST SP 800-171 Rev. 3: 03.11.02; NIST SP 800-53 Rev. 5: RA-5, SR-3; AICPA Trust Services Criteria (SOC 2): CC7.1.  
Remediation due 2027-01-10 (30 days, high severity). Owner: unassigned.

**F-003 — AI systems and agents are inventoried**  
Affects ISO/IEC 27001:2022 Annex A: A.5.9; ISO/IEC 42001:2023 Annex A (AI management): A.4.2, A.6.2.7; NIST SP 800-53 Rev. 5: CM-8, PM-5; NIST AI Risk Management Framework 1.0: MAP 1.1, MAP 2.1, GOVERN 1.6; AICPA Trust Services Criteria (SOC 2): CC6.1, CC3.2.  
Remediation due 2027-01-10 (30 days, high severity). Owner: unassigned.

**F-004 — Model, prompt and configuration changes are version controlled**  
Affects ISO/IEC 27001:2022 Annex A: A.8.32; ISO/IEC 42001:2023 Annex A (AI management): A.6.2.3, A.6.2.5, A.6.2.6; NIST SP 800-53 Rev. 5: CM-3, CM-4; NIST AI Risk Management Framework 1.0: MANAGE 4.1, MAP 2.2; AICPA Trust Services Criteria (SOC 2): CC8.1.  
Remediation due 2027-01-10 (30 days, high severity). Owner: unassigned.

## 6. Evidence index

Every status above resolves to a row here. Hashes are of the captured content at collection time, so an assessor can confirm nothing was edited afterwards.

| ID | Type | Source | Collected | SHA-256 | Supports |
|---|---|---|---|---|---|
| E-001 | note | `validator` | 2026-12-11T15:14:22 | `61f0d0fb2b2be807…` | chk-access-review-recorded |
| E-002 | note | `validator` | 2026-12-11T15:14:22 | `cbd888fe4060e4a5…` | chk-ai-acceptable-use |
| E-003 | note | `validator` | 2026-12-11T15:14:22 | `96dbb841d0c00700…` | chk-ai-adversarial-testing |
| E-004 | note | `validator` | 2026-12-11T15:14:22 | `4aa985915b4d37ea…` | chk-ai-incident-exercise |
| E-005 | command-output | `tools/checks/ai_inventory_present.sh` | 2026-12-11T15:14:22 | `872d1636da76a5fc…` | chk-ai-inventory-present |
| E-006 | command-output | `tools/checks/ai_keys_not_in_source.sh` | 2026-12-11T15:14:22 | `5c2d3bcb089f8c7a…` | chk-ai-keys-not-in-source |
| E-007 | note | `validator` | 2026-12-11T15:14:22 | `c8d52fdd20dbb752…` | chk-ai-supplier-terms |
| E-008 | command-output | `tools/checks/audit_logging_configured.sh` | 2026-12-11T15:14:22 | `16fe6f6f92f0d834…` | chk-audit-logging-configured |
| E-009 | command-output | `tools/checks/authorization_enforced.sh` | 2026-12-11T15:14:22 | `806f9ebd6d67d860…` | chk-authorization-enforced |
| E-010 | command-output | `tools/checks/branch_protection.sh` | 2026-12-11T15:14:22 | `8ef28b0ff3d6c1d5…` | chk-branch-protection |
| E-011 | command-output | `tools/checks/data_provenance_recorded.sh` | 2026-12-11T15:14:22 | `1b3cfc2019b35e70…` | chk-data-provenance-recorded |
| E-012 | command-output | `tools/checks/dependency_scan.sh` | 2026-12-11T15:14:22 | `46301db02c0eca04…` | chk-dependency-scan |
| E-013 | command-output | `tools/checks/encryption_at_rest.sh` | 2026-12-11T15:14:22 | `7e76ce062abb4b19…` | chk-encryption-at-rest |
| E-014 | command-output | `tools/checks/guardrail_logging_configured.sh` | 2026-12-11T15:14:22 | `1ef8d2b26f242c03…` | chk-guardrail-logging-configured |
| E-015 | command-output | `tools/checks/iac_present.sh` | 2026-12-11T15:14:22 | `026ffd2d6b7fe8a7…` | chk-iac-present |
| E-016 | note | `validator` | 2026-12-11T15:14:22 | `3cfbab18e950baef…` | chk-ir-exercise-evidence |
| E-017 | command-output | `tools/checks/least_functionality.sh` | 2026-12-11T15:14:22 | `4508ad430462ba59…` | chk-least-functionality |
| E-018 | note | `validator` | 2026-12-11T15:14:22 | `16d35cd6729e2c9c…` | chk-log-review-cadence |
| E-019 | command-output | `tools/checks/mfa_enforced.sh` | 2026-12-11T15:14:22 | `24e7385f582007da…` | chk-mfa-enforced |
| E-020 | command-output | `tools/checks/model_registry_versioned.sh` | 2026-12-11T15:14:22 | `9d7bef312a43f33b…` | chk-model-registry-versioned |
| E-021 | command-output | `tools/checks/no_secrets_in_repo.sh` | 2026-12-11T15:14:22 | `4cf8cfe6513534b1…` | chk-no-secrets-in-repo |
| E-022 | note | `validator` | 2026-12-11T15:14:22 | `3e4b4da446e8811b…` | chk-policy-approved |
| E-023 | command-output | `tools/checks/prompts_version_controlled.sh` | 2026-12-11T15:14:22 | `1fb45242ad98f1a6…` | chk-prompts-version-controlled |
| E-024 | note | `validator` | 2026-12-11T15:14:22 | `b22d05a14108852f…` | chk-remediation-sla |
| E-025 | note | `validator` | 2026-12-11T15:14:22 | `33299856472e02de…` | chk-restore-test-evidence |
| E-026 | note | `validator` | 2026-12-11T15:14:22 | `30e1f46f8f689a65…` | chk-shadow-ai-detection |
| E-027 | command-output | `tools/checks/tls_minimum_version.sh` | 2026-12-11T15:14:22 | `ca93824bcea7fd08…` | chk-tls-minimum-version |

### 6.1 Test detail

**chk-access-review-recorded** — Access was reviewed within the defined period and the outcome recorded  
Method: Examine / Interview · Controls: BL-AC-01 · Result: requires-attestation · Evidence: E-001  
Objective: Within the last review period, did an accountable owner review every account with access to the system boundary, and is the outcome — including revocations — recorded?  

> no attestation at attestations/chk-access-review-recorded.json

**chk-ai-acceptable-use** — AI acceptable use is published, approved and acknowledged  
Method: Examine / Interview · Controls: BL-AI-09 · Result: requires-attestation · Evidence: E-002  
Objective: Is there a current, approved AI acceptable-use policy, and have the people in scope acknowledged it within the review period?  

> no attestation at attestations/chk-ai-acceptable-use.json

**chk-ai-adversarial-testing** — Adversarial testing has been performed and the findings actioned  
Method: Examine / Interview · Controls: BL-AI-04 · Result: requires-attestation · Evidence: E-003  
Objective: Within the last twelve months, was this system tested adversarially — prompt injection, jailbreak, training-data extraction, tool misuse — and were the findings either fixed or accepted with a recorded reason?  

> no attestation at attestations/chk-ai-adversarial-testing.json

**chk-ai-incident-exercise** — An AI-specific incident scenario has been exercised  
Method: Examine / Interview · Controls: BL-AI-08 · Result: requires-attestation · Evidence: E-004  
Objective: Within the last twelve months, was the incident process exercised against an AI failure — harmful output, model compromise, agent taking an unintended action, provider outage — with lessons assigned?  

> no attestation at attestations/chk-ai-incident-exercise.json

**chk-ai-inventory-present** — An AI system and agent inventory is maintained in source  
Method: Test · Controls: BL-AI-01 · Result: fail · Evidence: E-005  
Objective: A tracked inventory (ai-inventory.json/yaml, or ai/inventory.*) listing each model, agent or AI service with a named owner and purpose.  

```
$ "$BASELINE_HOME/tools/checks/ai_inventory_present.sh"  (exit 1)
FAIL: no AI system or agent inventory tracked in source (expected ai-inventory.json|yaml or ai/inventory.*)
```

**chk-ai-keys-not-in-source** — AI provider credentials are not committed to the repository  
Method: Test · Controls: BL-AI-03, BL-IA-02 · Result: pass · Evidence: E-006  
Objective: No tracked file contains a provider key literal (sk-, anthropic, Bearer token assigned to an AI client) outside placeholders.  

```
$ "$BASELINE_HOME/tools/checks/ai_keys_not_in_source.sh"  (exit 0)
PASS: no AI provider credentials in 0 tracked files
```

**chk-ai-supplier-terms** — AI suppliers are classified and their terms recorded  
Method: Examine / Interview · Controls: BL-AI-06 · Result: requires-attestation · Evidence: E-007  
Objective: For every third-party model or AI service in the inventory, has it been classified as a subservice organization (carved out or included), and do the signed terms state retention and whether your data trains their models?  

> no attestation at attestations/chk-ai-supplier-terms.json

**chk-audit-logging-configured** — Security-relevant events are logged with actor, action, object and time  
Method: Test · Controls: BL-AU-01 · Result: fail · Evidence: E-008  
Objective: A tracked logging configuration emits structured events carrying actor, action, object and timestamp fields.  

```
$ "$BASELINE_HOME/tools/checks/audit_logging_configured.sh"  (exit 1)
FAIL: no logging or audit configuration tracked
```

**chk-authorization-enforced** — Authorization is enforced in code, not left to convention  
Method: Test · Controls: BL-AC-02 · Result: inconclusive · Evidence: E-009  
Objective: Tracked source contains an authorization layer (policy, middleware, decorator or guard) and at least one test exercising a denial path.  

```
$ "$BASELINE_HOME/tools/checks/authorization_enforced.sh"  (exit 2)
INCONCLUSIVE: not a git work tree
```

**chk-branch-protection** — The default branch requires review before merge  
Method: Test · Controls: BL-CM-02 · Result: inconclusive · Evidence: E-010  
Objective: Default branch requires at least one approving review and blocks direct pushes. Reports inconclusive when the host API is unreachable.  

```
$ "$BASELINE_HOME/tools/checks/branch_protection.sh"  (exit 2)
INCONCLUSIVE: host API unreachable
```

**chk-data-provenance-recorded** — Training and fine-tuning data provenance is recorded  
Method: Test · Controls: BL-AI-10 · Result: not-applicable · Evidence: E-011  
Objective: A tracked provenance record naming each dataset's source, licence or rights basis, and whether it contains personal data.  

```
$ "$BASELINE_HOME/tools/checks/data_provenance_recorded.sh"  (exit 3)
NOT APPLICABLE: no training, fine-tuning or dataset artefacts tracked in this repository
```

**chk-dependency-scan** — Dependencies are inventoried and scanned for known vulnerabilities  
Method: Test · Controls: BL-RA-01 · Result: fail · Evidence: E-012  
Objective: A lockfile is tracked and a scan report dated within 30 days exists at evidence/dependency-scan.json.  

```
$ "$BASELINE_HOME/tools/checks/dependency_scan.sh"  (exit 1)
FAIL: no dependency lockfile tracked — component inventory is not pinned
```

**chk-encryption-at-rest** — Stored data is declared encrypted  
Method: Test · Controls: BL-SC-02 · Result: inconclusive · Evidence: E-013  
Objective: Every tracked datastore or bucket declaration enables encryption, and none disables it explicitly.  

```
$ "$BASELINE_HOME/tools/checks/encryption_at_rest.sh"  (exit 2)
INCONCLUSIVE: no tracked infrastructure declarations
```

**chk-guardrail-logging-configured** — Guardrail and moderation decisions are logged  
Method: Test · Controls: BL-AI-05 · Result: pass · Evidence: E-014  
Objective: A tracked guardrail, filter or moderation path that records its verdict, the input reference and the decision reason.  

```
$ "$BASELINE_HOME/tools/checks/guardrail_logging_configured.sh"  (exit 0)
PASS: guardrail decisions are logged:
catalog/crosswalk.json
checks/chk-guardrail-logging-configured.json
checks/index.html
README.md
examples/example-artifact.json
```

**chk-iac-present** — Infrastructure and application configuration is declared in source  
Method: Test · Controls: BL-CM-01 · Result: inconclusive · Evidence: E-015  
Objective: At least one tracked declarative configuration file (Terraform, Kubernetes manifest, Compose, Ansible, CloudFormation, Helm).  

```
$ "$BASELINE_HOME/tools/checks/iac_present.sh"  (exit 2)

```

**chk-ir-exercise-evidence** — The incident response process has been exercised  
Method: Examine / Interview · Controls: BL-IR-01 · Result: requires-attestation · Evidence: E-016  
Objective: Within the last twelve months, was the incident response process exercised or invoked, and were lessons recorded and assigned?  

> no attestation at attestations/chk-ir-exercise-evidence.json

**chk-least-functionality** — No service is exposed to the world by default  
Method: Test · Controls: BL-CM-03 · Result: inconclusive · Evidence: E-017  
Objective: No tracked infrastructure declares 0.0.0.0/0 or ::/0 ingress, and no container image exposes a management port.  

```
$ "$BASELINE_HOME/tools/checks/least_functionality.sh"  (exit 2)
INCONCLUSIVE: no tracked infrastructure declarations to inspect
```

**chk-log-review-cadence** — Security events are reviewed on the stated cadence  
Method: Examine / Interview · Controls: BL-AU-02 · Result: requires-attestation · Evidence: E-018  
Objective: Over the last three cadence periods, was the security event review performed on time, and were anomalies either actioned or explicitly dismissed with a reason?  

> no attestation at attestations/chk-log-review-cadence.json

**chk-mfa-enforced** — Multi-factor authentication is enforced for privileged access  
Method: Test · Controls: BL-IA-01 · Result: inconclusive · Evidence: E-019  
Objective: The identity provider or code-hosting organization reports MFA required for all members. Inconclusive when the provider cannot be queried.  

```
$ "$BASELINE_HOME/tools/checks/mfa_enforced.sh"  (exit 2)
INCONCLUSIVE
```

**chk-model-registry-versioned** — Models are registered with version, data reference and approval  
Method: Test · Controls: BL-AI-02 · Result: fail · Evidence: E-020  
Objective: A tracked model registry where each entry carries a version or pinned model id, a training or evaluation data reference, and an approver.  

```
$ "$BASELINE_HOME/tools/checks/model_registry_versioned.sh"  (exit 1)
FAIL: no model registry tracked in source
```

**chk-no-secrets-in-repo** — No credentials, keys or tokens committed to the repository  
Method: Test · Controls: BL-IA-02 · Result: inconclusive · Evidence: E-021  
Objective: No match for private-key headers, AWS-style key ids, or high-entropy assignments to secret-named variables in tracked files.  

```
$ "$BASELINE_HOME/tools/checks/no_secrets_in_repo.sh"  (exit 2)
not a git work tree
```

**chk-policy-approved** — Policy is current and approved by the accountable role  
Method: Examine / Interview · Controls: BL-PL-01 · Result: requires-attestation · Evidence: E-022  
Objective: Is each policy in scope within its review period and approved by the named accountable role — and for generated policy, did that role review the generated text rather than only the request to generate it?  

> no attestation at attestations/chk-policy-approved.json

**chk-prompts-version-controlled** — System prompts and AI configuration are version controlled  
Method: Test · Controls: BL-AI-02 · Result: pass · Evidence: E-023  
Objective: Prompts and model parameters live in tracked files rather than being assembled from untracked configuration at runtime.  

```
$ "$BASELINE_HOME/tools/checks/prompts_version_controlled.sh"  (exit 0)
PASS: prompts and model configuration are version controlled
in-source prompt definitions:
schema/artifact.schema.json
brand/BRAND.md
examples/baseline-scope.example.json
examples/example-artifact.json
```

**chk-remediation-sla** — Findings are remediated within the defined window  
Method: Examine / Interview · Controls: BL-SI-01 · Result: requires-attestation · Evidence: E-024  
Objective: For findings opened in the last period, were severities assigned and deadlines met — and where missed, is there a recorded, time-bounded exception approved by an accountable role?  

> no attestation at attestations/chk-remediation-sla.json

**chk-restore-test-evidence** — A restoration from backup has been tested and evidenced  
Method: Examine / Interview · Controls: BL-CP-01 · Result: requires-attestation · Evidence: E-025  
Objective: Within the last twelve months, was data restored from backup into a usable state, and does the record show what was restored, by whom, and how success was confirmed?  

> no attestation at attestations/chk-restore-test-evidence.json

**chk-shadow-ai-detection** — Unsanctioned AI use is actively looked for  
Method: Examine / Interview · Controls: BL-AI-07 · Result: requires-attestation · Evidence: E-026  
Objective: In the last period, did someone actively look for AI tools in use outside the inventory — egress, SSO, expense or endpoint signals — and was anything found reconciled?  

> no attestation at attestations/chk-shadow-ai-detection.json

**chk-tls-minimum-version** — External interfaces negotiate TLS 1.2 or higher  
Method: Test · Controls: BL-SC-01 · Result: inconclusive · Evidence: E-027  
Objective: Every host in evidence/endpoints.txt refuses TLS 1.0/1.1 and completes a TLS 1.2+ handshake.  

```
$ "$BASELINE_HOME/tools/checks/tls_minimum_version.sh"  (exit 2)
INCONCLUSIVE: no evidence/endpoints.txt — nothing declared in scope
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
| Partially satisfied | other than satisfied | Exception noted | Minor nonconformity |
| Undetermined (not tested) | not assessed | Test not performed | Not assessed |
| Awaiting attestation | not assessed | Management assertion outstanding | Evidence outstanding |
| No check defined | not assessed | Not covered by this engagement | Outside current scope of testing |
| Not applicable | not applicable | Not applicable | Excluded in SoA, justified |

*Not applicable* requires a written justification, recorded in §3. *No check defined* means the Baseline registry has no test for that control yet — a gap in the tooling, not a finding against the system. The two are never merged.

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
- This is an **Attested** record. Execution and reporting were controlled by the assessed organization and carry no independence claim.
