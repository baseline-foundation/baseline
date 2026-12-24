# Crosswalk 0.5.0 — the first batch from the coverage audit

Researched 2026-12-24. The crosswalk is still `seed`: an accredited assessor should review
these mappings before anyone relies on them.

## Why

On 2026-12-24 every requirement in the seven frameworks was listed and compared with the
crosswalk (`catalog/requirements.json`, `catalog/coverage-notes.md`). 399 were not mapped.
Each now has a planned home, and `tools/coverage.py` keeps that true: the self-test fails if
a requirement has no home, or a mapping points at something that does not exist. This
release ships the three controls that mostly record what Baseline already produces.

## Fixed

**BL-SC-02** mapped SP 800-171 r3 **03.13.16**, which r3 withdrew and incorporated into
**03.13.08** (transmission and storage confidentiality). It now maps 03.13.08, and also
03.13.11 (cryptographic protection), which applies to stored data as much as to data in
transit. The coverage check found the withdrawn mapping, and would have refused it when it
was written.

## BL-PL-02 — A policy and procedures cover every control family

| Framework | Mapping | Why |
|---|---|---|
| NIST SP 800-53 r5 | AC-1, AT-1, AU-1, CA-1, CM-1, CP-1, IA-1, IR-1, MA-1, MP-1, PE-1, PS-1, RA-1, SA-1, SC-1, SI-1, SR-1 | Each family's first control: policy and procedures, documented, disseminated, and reviewed. PL-1 stays on BL-PL-01. |
| NIST SP 800-171 r3 | 03.15.01 | Policy and procedures for the security requirements, the one cross-family policy requirement in r3 (also on BL-PL-01). |
| HIPAA Security Rule | 164.316(b)(2)(ii), (iii) | Documentation is available to those responsible, and reviewed and updated periodically. |

Considered and not used: ISO/IEC 27001 A.5.4 (management responsibilities) asks that management require personnel to apply policies, which is a governance question, not an inventory one. It is planned for BL-GV-01.

## BL-PL-03 — The system security plan states every control

| Framework | Mapping | Why |
|---|---|---|
| NIST SP 800-53 r5 | PL-2, PL-10, PL-11 | System security plan; baseline selection; baseline tailoring (each control implemented or scoped out with a reason). |
| NIST SP 800-171 r3 | 03.15.02 | System security plan (also on BL-PL-01, which covers the policy side). |

Not yet checked: PL-2 and 03.15.02 also ask that the plan is reviewed and updated
periodically. The check reads what the plan states, not when it was last reviewed.

Considered and not used: SOC 2 CC5.2 (general control activities over technology) is about choosing controls, which is closer to governance; planned for BL-GV-01.

## BL-CA-02 — The system is assessed and open findings are tracked to closure

| Framework | Mapping | Why |
|---|---|---|
| NIST SP 800-53 r5 | CA-2, CA-2(1), CA-5 | Control assessments; independent assessors (the judgment check); plan of action and milestones. |
| NIST SP 800-171 r3 | 03.12.01, 03.12.02 | Security assessment; plan of action and milestones. |
| ISO/IEC 27001:2022 | A.5.35, A.5.36 | Independent review of information security; compliance with policies, rules and standards. |
| SOC 2 TSC (2017) | CC4.2 | Deficiencies are communicated to those responsible for corrective action. |
| HIPAA Security Rule | 164.308(a)(8) | Periodic technical and nontechnical evaluation. |

Considered and not used: ISO/IEC 27001 A.8.34 (protection of systems during audit testing) is about planning assessments so they do not disrupt operations, which the checks here do not test; planned for BL-GV-01.
