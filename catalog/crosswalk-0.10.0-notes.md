# Crosswalk 0.10.0 — mapping notes

This release maps the 25 optional SOC 2 criteria that had no Baseline control: availability (A1.1), confidentiality (C1.1, C1.2), processing integrity (PI1.1 to PI1.5) and privacy (P1.1 to P8.1, apart from P4.1, which 0.9.0 mapped). It adds 4 controls (BL-PI-01, BL-PT-02, BL-PT-03, BL-PT-04) and extends 4 others (BL-SC-05, BL-RA-02, BL-MP-01, BL-PT-01).

The SOC 2 criteria are now all counted: 61 of 61, not only the 33 common criteria. With them, every counted requirement in the seven frameworks has a Baseline control: 603 of 603. The optional categories are still decided per system: each one applies when the organization includes it in its examination, which the scope file's facts record (for example `privacy.commitments`).

These mappings are proposals and still need review (status: seed):
- An AI agent (Claude) drafted them on 2026-12-26.
- The criteria titles are abbreviated. They need checking against the AICPA's published text, including the points of focus.
- Every new check is a judgment check, answered by an accountable person with cited evidence.

## BL-SC-05 — The system withstands floods of traffic and does not run out of capacity (extended)

Its capacity settings (`capacity.monitored`, `capacity.planned`) now also serve A1.1.

| Framework | Requirement |
|---|---|
| SOC 2 | A1.1 Capacity managed to meet objectives |

## BL-RA-02 — Risks to the system are assessed and treated, and its information is classified (extended)

Checks: `chk-confidential-information-identified` (Confidential information is identified and protected as confidential). C1.1 sits with the control that classifies information. Under a devices-and-media control, a laptop-management failure would read as a confidentiality exception.

| Framework | Requirement |
|---|---|
| SOC 2 | C1.1 Confidential information identified and maintained |

## BL-MP-01 — Records are kept as long as required and information is deleted when it is not (extended)

`chk-information-deleted` already asks whether information is deleted when its period ends, with each deletion recorded.

| Framework | Requirement |
|---|---|
| SOC 2 | C1.2 Confidential information disposed of |

## BL-PT-01 — Personal information is protected, and its use is limited (extended)

Checks: `chk-personal-information-lifecycle` (Personal information is collected only as needed, kept only as long as stated, and disposed of securely).

| Framework | Requirement |
|---|---|
| SOC 2 | P3.1 Collection consistent with objectives |
| SOC 2 | P4.2 Retention of personal information |
| SOC 2 | P4.3 Disposal of personal information |

## BL-PI-01 — Processing is specified, and its inputs, processing, outputs and stored data are complete and accurate

Checks: `chk-processing-specified`, `chk-processing-integrity`.

| Framework | Requirement |
|---|---|
| SOC 2 | PI1.1 Processing definitions and quality information |
| SOC 2 | PI1.2 Input controls |
| SOC 2 | PI1.3 Processing controls |
| SOC 2 | PI1.4 Output controls |
| SOC 2 | PI1.5 Stored data controls |

## BL-PT-02 — People are told how their personal information is used, and choose

Checks: `chk-privacy-notice-and-consent`.

| Framework | Requirement |
|---|---|
| SOC 2 | P1.1 Notice of privacy practices |
| SOC 2 | P2.1 Choice and consent |
| SOC 2 | P3.2 Explicit consent where required |

## BL-PT-03 — People can see, correct and ask about their personal information

Checks: `chk-data-subject-requests`.

| Framework | Requirement |
|---|---|
| SOC 2 | P5.1 Access by data subjects |
| SOC 2 | P5.2 Correction of personal information |
| SOC 2 | P7.1 Quality of personal information |
| SOC 2 | P8.1 Inquiries, complaints and disputes |

## BL-PT-04 — Disclosures of personal information are authorized and recorded, and breaches are notified

Checks: `chk-disclosures-recorded`, `chk-privacy-breach-notification`.

| Framework | Requirement |
|---|---|
| SOC 2 | P6.1 Disclosure to third parties with consent |
| SOC 2 | P6.2 Record of authorized disclosures |
| SOC 2 | P6.3 Record of unauthorized disclosures |
| SOC 2 | P6.4 Commitments from third parties |
| SOC 2 | P6.5 Notification of unauthorized disclosure by third parties |
| SOC 2 | P6.6 Notification to data subjects of breaches |
| SOC 2 | P6.7 Accounting of disclosures provided |
