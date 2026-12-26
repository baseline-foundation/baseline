# Crosswalk 0.9.0 — mapping notes

This release adds 6 controls (BL-AC-08, BL-AT-01, BL-CA-03, BL-CM-05, BL-MA-01, BL-PT-01) and extends 9 others. With them, every requirement Baseline counts in the seven frameworks has a Baseline control mapped to it: 575 of 575. The counted part is the SP 800-53 moderate baseline's base controls, SP 800-171 r3, ISO 27001 Annex A, the SOC 2 common criteria, the HIPAA Security Rule, ISO 42001 Annex A and the NIST AI RMF. The optional SOC 2 categories are decided per system, and most are not mapped yet.

Eight general requirements that were mapped only through AI controls are now also mapped to a general control, so a system without AI still has them tested:
- NIST SP 800-53 AT-2, ISO 27001 A.6.3 and SOC 2 CC1.4 go to BL-AT-01.
- NIST SP 800-53 CM-8 and ISO 27001 A.5.9 go to BL-CM-05.
- NIST SP 800-53 CM-4 goes to BL-CM-02.
- ISO 27001 A.5.34 and SOC 2 P4.1 go to BL-PT-01.

These mappings are proposals and still need review (status: seed):
- An AI agent (Claude) drafted them on 2026-12-26.
- It compared each SP 800-53 mapping with the control's statement in NIST's OSCAL catalog.
- The other frameworks' titles are abbreviated. They need checking against the published or licensed texts.
- Every new check is a judgment check.
- Script-checkable extensions planned earlier (AU-12, AU-7, AU-5) are judgment checks for now, citing the organization's evidence.

Full mapping is not a claim that every requirement is tested by a script. Many requirements, such as training, authorization to operate and maintenance, are answered by an accountable person with cited evidence. That is the honest way to cover them.

## BL-AC-08 — What is made public is checked for nonpublic information

Only named people may publish the system's information, they know what must not be published, content is reviewed before it goes out, and published content is reviewed again and corrected.

Checks: `chk-public-content-reviewed` (Published content is limited to named people and reviewed for nonpublic information).

| Framework | Requirement |
|---|---|
| 800-53 | AC-22 Publicly Accessible Content |
| 800-171 | 03.01.22 Publicly Accessible Content |

## BL-AT-01 — People are trained for security, for their role, and for incidents and contingencies

Everyone with access gets security awareness training and reminders; people in security, incident and contingency roles get role-based training before they act and periodically after; training content is kept current with lessons learned; and training records are kept.

Checks: `chk-security-training` (People are trained in security for their role, with records kept).

| Framework | Requirement |
|---|---|
| 800-53 | AT-2 Literacy Training and Awareness |
| 800-53 | AT-3 Role-based Training |
| 800-53 | AT-4 Training Records |
| 800-53 | CP-3 Contingency Training |
| 800-53 | IR-2 Incident Response Training |
| 800-171 | 03.02.01 Literacy Training and Awareness |
| 800-171 | 03.02.02 Role-Based Training |
| 800-171 | 03.06.04 Incident Response Training |
| HIPAA | 164.308(a)(5)(i) Security awareness and training |
| HIPAA | 164.308(a)(5)(ii)(A) Security reminders |
| ISO 27001 | A.6.3 Information security awareness, education and training |
| SOC 2 | CC1.4 Commitment to competence |

## BL-CA-03 — A senior official authorizes the system to operate

A named senior official is the system's authorizing official, accepts the risk and any inherited controls, authorizes it to operate before it does, and renews that authorization on a set cadence.

Checks: `chk-authorization-to-operate` (A senior official has authorized the system to operate, and renews it).

| Framework | Requirement |
|---|---|
| 800-53 | CA-6 Authorization |

## BL-CM-05 — Where the system's information lives, and its components, are recorded

An inventory of the system's components is kept, and the location of its information, the components that process and store it, and who can reach them are documented, with changes recorded.

Checks: `chk-information-location` (The system's components and where its information lives are documented).

| Framework | Requirement |
|---|---|
| 800-53 | CM-8 System Component Inventory |
| 800-53 | CM-12 Information Location |
| 800-171 | 03.04.10 System Component Inventory |
| 800-171 | 03.04.11 Information Location |
| ISO 27001 | A.5.9 Inventory of information and other associated assets |

## BL-MA-01 — Maintenance of the system is controlled, timely and done by authorized people

Maintenance and repair are scheduled, approved, recorded and checked afterwards; maintenance tools are approved and controlled; only authorized people maintain the system; and support or parts can be had quickly when something fails. Where a provider maintains the components, that is recorded as inherited.

Checks: `chk-maintenance-controlled` (Maintenance is approved, recorded, checked afterwards and done by authorized people).

| Framework | Requirement |
|---|---|
| 800-53 | MA-2 Controlled Maintenance |
| 800-53 | MA-3 Maintenance Tools |
| 800-53 | MA-6 Timely Maintenance |
| 800-171 | 03.07.04 Maintenance Tools |
| 800-171 | 03.07.06 Maintenance Personnel |

## BL-PT-01 — Personal information is protected, and its use is limited

Where the system holds personal information, the organization knows what it holds and why, protects it as its privacy obligations require, and uses it only for the purposes it has stated.

Checks: `chk-personal-information-protected` (Personal information is identified, protected, and used only for stated purposes).

| Framework | Requirement |
|---|---|
| ISO 27001 | A.5.34 Privacy and protection of PII |
| SOC 2 | P4.1 Use of personal information limited |

## BL-AC-01 — Account lifecycle is managed and evidenced (extended)

Checks: `chk-identity-proofing` (People are identity-proofed before they get accounts).

| Framework | Requirement |
|---|---|
| 800-53 | IA-12 Identity Proofing |

IA-12 applies to everyone given an account, not only to outside users, so it sits with the account lifecycle rather than with BL-IA-05.

## BL-AU-01 — Security-relevant events are logged with sufficient content (extended)

Checks: `chk-audit-record-generation` (Each component generates the audit records it is meant to, and someone can choose which).

| Framework | Requirement |
|---|---|
| 800-53 | AU-12 Audit Record Generation |
| 800-171 | 03.03.03 Audit Record Generation |

## BL-AU-02 — Logs are reviewed and anomalies are actioned (extended)

Checks: `chk-audit-reduction` (Audit records can be searched and reported on without altering them).

| Framework | Requirement |
|---|---|
| 800-53 | AU-7 Audit Record Reduction and Report Generation |
| 800-171 | 03.03.06 Audit Record Reduction and Report Generation |

## BL-CA-01 — Automated security controls show they are still running (extended)

Checks: `chk-logging-failure-alerts` (A failure of audit logging alerts someone, who acts on it).

| Framework | Requirement |
|---|---|
| 800-53 | AU-5 Response to Audit Logging Process Failures |
| 800-171 | 03.03.04 Response to Audit Logging Process Failures |

## BL-CM-01 — A baseline configuration exists and is version controlled (extended)

Checks: `chk-configuration-plan` (A configuration management plan sets out roles, items and how they are controlled).

| Framework | Requirement |
|---|---|
| 800-53 | CM-9 Configuration Management Plan |

## BL-CM-02 — Changes are reviewed before they reach production (extended)

Checks: `chk-change-impact-analysed` (The security and privacy impact of a change is analysed before it is approved).

| Framework | Requirement |
|---|---|
| 800-53 | CM-4 Impact Analyses |

A review alone does not show that a change's impact was analysed, so CM-4 has its own check.

## BL-CP-01 — Backups exist and restoration has been tested (extended)

Checks: `chk-backup-before-moving` (A retrievable exact copy is made before equipment holding health information is moved).

| Framework | Requirement |
|---|---|
| HIPAA | 164.310(d)(2)(iv) Data backup and storage |

## BL-PL-02 — A policy and procedures cover every control family (extended)

Checks: `chk-documentation-retention` (Security documentation is kept for six years).

| Framework | Requirement |
|---|---|
| HIPAA | 164.316(b)(2)(i) Time limit (retain 6 years) |

## BL-SC-01 — Data in transit is encrypted with current protocols (extended)

Checks: `chk-crypto-module-authentication` (Authentication to cryptographic modules meets the applicable requirements).

| Framework | Requirement |
|---|---|
| 800-53 | IA-7 Cryptographic Module Authentication |

IA-7 sits with BL-SC-01 because that control already maps SC-13, cryptographic protection, which sets the module requirements IA-7 applies to authentication.
