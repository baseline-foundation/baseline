# Crosswalk 0.7.0 — mapping notes

This release adds 14 new controls and extends 5 others, so that every ISO/IEC 27001:2022 Annex A control has a Baseline control mapped to it (93 of 93).

Each control takes the requirements that the coverage audit planned for it, in every framework. These mappings are proposals and still need review, like the rest of the crosswalk (status: seed):

- An AI agent (Claude) drafted them on 2026-12-25, and the maintainer approved publishing them as proposals.
- It compared each NIST mapping with the control's statement in NIST's OSCAL catalogs.
- The ISO, SOC 2 and HIPAA titles here are abbreviated. A person should check those mappings against the published or licensed texts.

Every new control is a judgment control. An accountable person answers its questions with cited evidence, and Baseline records the answer.

Baseline asks about people and premises (BL-PS-02, BL-PE-01, BL-MP-02) and never assumes them. For a system run in the cloud, BL-PE-01's provider check is where the protection inherited from the provider, and the provider's assurance, are recorded.

With these controls, SOC 2's common criteria are mapped in full too (33 of 33). Four other changes go with them:

- **AI RMF requirements re-planned.** Some requirements planned for these controls fit only as an AI matter: NIST AI RMF GOVERN 2.3, 3.1, 3.2 and 4.1 to 4.3, and MANAGE 1.1 to 1.4. They are re-planned for BL-AI-12, the planned AI governance control.
- **CC5.1 and CC5.2 moved.** SOC 2 CC5.1 and CC5.2 (selecting control activities) map to BL-RA-02, where the risk treatment chooses the controls. The first plan had them under BL-GV-01.
- **General controls for AI-only requirements.** Nine requirements were mapped only through AI controls. They now also map to the general control planned for them, so a system without AI still has them tested.
- **Reviewed and adjusted before release.** A separate review by another AI agent moved SP 800-53 CP-8 (alternate telecommunications) from BL-PE-01 to BL-CP-02, added A.5.29 to BL-CP-02, added A.7.10 and A.7.14 to the records and media controls, and widened several questions so that each mapped requirement's substance is asked.
- **Data leakage moved.** ISO A.8.12 (data leakage prevention) maps to BL-MP-02, the devices and media control, not to BL-MP-01 as first planned.

## BL-GV-01 — Security roles are assigned, management owns security, and audits are run safely

Named people hold the system's security roles with the authority and resources to carry them out; top management reviews security and holds people to it; and audit tests are agreed and run so they do not disrupt the system.

Checks: `chk-security-roles-assigned` (The system's security roles are assigned to named people with the authority and resources they need), `chk-management-review` (Top management reviews the system's security and holds people to it), `chk-audit-testing-protected` (Audit tests on the live system are agreed and run so they do not disrupt it).

| Framework | Requirement |
|---|---|
| 800-53 | SA-2 Allocation of Resources |
| ISO 27001 | A.5.2 Information security roles and responsibilities |
| ISO 27001 | A.5.4 Management responsibilities |
| ISO 27001 | A.8.34 Protection of information systems during audit testing |
| SOC 2 | CC1.2 Board independence and oversight |
| SOC 2 | CC1.3 Structures, reporting lines, authorities |
| SOC 2 | CC1.5 Accountability |
| SOC 2 | CC2.1 Relevant, quality information |
| SOC 2 | CC2.2 Internal communication |
| HIPAA | 164.308(a)(2) Assigned security responsibility |

## BL-AC-04 — Duties that conflict are separated

Duties that should not rest with one person are identified, and access is set so one person cannot perform both, or the conflict is recorded with a compensating control.

Checks: `chk-duties-separated` (Conflicting duties are identified and separated, or the conflict is compensated).

| Framework | Requirement |
|---|---|
| 800-53 | AC-5 Separation of Duties |
| 800-171 | 03.01.04 Separation of Duties |
| ISO 27001 | A.5.3 Segregation of duties |

## BL-IR-03 — Incidents are reported inside the organization and to those who must be told

People know how and how fast to report a suspected incident; the authorities, regulators, customers and others who must be told are known with their deadlines; and help with handling an incident is available.

Checks: `chk-incident-reporting` (Who must be told of an incident, by whom and how fast, is recorded).

| Framework | Requirement |
|---|---|
| 800-53 | IR-6 Incident Reporting |
| 800-53 | IR-7 Incident Response Assistance |
| ISO 27001 | A.5.5 Contact with authorities |
| SOC 2 | CC2.3 External communication |

## BL-SA-02 — Security is built into how the system is developed and designed

The system is developed through a life cycle with security at each stage and in every project that changes it, and its security architecture and the engineering principles applied to it are written down.

Checks: `chk-secure-development-lifecycle` (Security is part of each stage of development and of every project), `chk-security-architecture` (The system's security architecture and engineering principles are written down and applied).

| Framework | Requirement |
|---|---|
| 800-53 | PL-8 Security and Privacy Architectures |
| 800-53 | SA-3 System Development Life Cycle |
| 800-53 | SA-8 Security and Privacy Engineering Principles |
| 800-171 | 03.16.01 Security Engineering Principles |
| ISO 27001 | A.5.8 Information security in project management |
| ISO 27001 | A.8.25 Secure development life cycle |
| ISO 27001 | A.8.27 Secure system architecture and engineering principles |

## BL-PS-01 — People accept the rules of use and confidentiality before they get access

Everyone with access has acknowledged the rules for using the system and its information and signed a confidentiality or access agreement before access is granted, and does so again when the rules change.

Checks: `chk-access-agreements` (Everyone with access has accepted the rules of use and a confidentiality agreement).

| Framework | Requirement |
|---|---|
| 800-53 | PL-4 Rules of Behavior |
| 800-53 | PS-6 Access Agreements |
| 800-171 | 03.15.03 Rules of Behavior |
| ISO 27001 | A.5.10 Acceptable use of information and other associated assets |
| ISO 27001 | A.6.6 Confidentiality or non-disclosure agreements |

## BL-MP-02 — The devices and media that hold the system's information are controlled

The laptops, phones and removable media through which people reach or carry the system's information are managed, its information is labelled, and devices and media are returned when people leave; or it is recorded that the information never reaches them.

Checks: `chk-endpoints-managed` (The devices people use to reach the system are managed), `chk-media-and-labelling` (Information is labelled, removable media are controlled, and assets come back).

| Framework | Requirement |
|---|---|
| 800-53 | AC-18 Wireless Access |
| 800-53 | AC-19 Access Control for Mobile Devices |
| 800-53 | CM-11 User-installed Software |
| 800-53 | MP-2 Media Access |
| 800-53 | MP-3 Media Marking |
| 800-53 | MP-4 Media Storage |
| 800-53 | MP-5 Media Transport |
| 800-53 | MP-7 Media Use |
| 800-53 | SC-15 Collaborative Computing Devices and Applications |
| 800-171 | 03.01.16 Wireless Access |
| 800-171 | 03.01.18 Access Control for Mobile Devices |
| 800-171 | 03.08.01 Media Storage |
| 800-171 | 03.08.02 Media Access |
| 800-171 | 03.08.04 Media Marking |
| 800-171 | 03.08.05 Media Transport |
| 800-171 | 03.08.07 Media Use |
| 800-171 | 03.13.12 Collaborative Computing Devices and Applications |
| ISO 27001 | A.5.11 Return of assets |
| ISO 27001 | A.5.13 Labelling of information |
| ISO 27001 | A.8.1 User end point devices |
| ISO 27001 | A.8.12 Data leakage prevention |
| ISO 27001 | A.8.23 Web filtering |
| ISO 27001 | A.7.10 Storage media |
| HIPAA | 164.310(b) Workstation use |
| HIPAA | 164.310(c) Workstation security |
| HIPAA | 164.310(d)(1) Device and media controls |
| HIPAA | 164.310(d)(2)(iii) Accountability |

## BL-RA-02 — Risks to the system are assessed and treated, and its information is classified

The system's risks are assessed at least yearly and each has a recorded treatment that chooses the controls; findings from assessments are responded to; and the information it holds is classified and the system categorized.

Checks: `chk-risk-assessment` (A current risk assessment has a treatment for every risk), `chk-information-classified` (The information the system holds is classified and the system categorized).

| Framework | Requirement |
|---|---|
| 800-53 | RA-2 Security Categorization |
| 800-53 | RA-3 Risk Assessment |
| 800-53 | RA-7 Risk Response |
| 800-53 | RA-9 Criticality Analysis |
| 800-171 | 03.11.01 Risk Assessment |
| 800-171 | 03.11.04 Risk Response |
| ISO 27001 | A.5.12 Classification of information |
| SOC 2 | CC3.1 Objectives specified |
| SOC 2 | CC3.2 Risk identification and analysis |
| SOC 2 | CC3.3 Fraud risk |
| SOC 2 | CC3.4 Changes that impact internal control |
| SOC 2 | CC5.1 Control activities selected |
| SOC 2 | CC5.2 General controls over technology |
| HIPAA | 164.308(a)(1)(i) Security management process |
| HIPAA | 164.308(a)(1)(ii)(B) Risk management |
| HIPAA | 164.308(a)(7)(ii)(E) Applications and data criticality analysis |

## BL-SR-01 — Suppliers, cloud services and information exchanges are under agreement

Every supplier and cloud service that handles the system's information is bound by agreed security terms and reviewed, the split of responsibilities with each cloud provider is known, and every exchange of information with other organizations' systems is recorded and authorized.

Checks: `chk-supplier-agreements` (Every supplier that handles the system's information is under agreed security terms and reviewed), `chk-cloud-services` (The split of security responsibilities with each cloud service is known and exit is planned), `chk-information-exchange` (Every exchange of information with other organizations is recorded and authorized).

| Framework | Requirement |
|---|---|
| 800-53 | AC-20 Use of External Systems |
| 800-53 | AC-21 Information Sharing |
| 800-53 | CA-3 Information Exchange |
| 800-53 | PS-7 External Personnel Security |
| 800-53 | SA-9 External System Services |
| 800-171 | 03.01.20 Use of External Systems |
| 800-171 | 03.12.05 Information Exchange |
| 800-171 | 03.16.03 External System Services |
| ISO 27001 | A.5.14 Information transfer |
| ISO 27001 | A.5.19 Information security in supplier relationships |
| ISO 27001 | A.5.20 Addressing information security within supplier agreements |
| ISO 27001 | A.5.22 Monitoring, review and change management of supplier services |
| ISO 27001 | A.5.23 Information security for use of cloud services |
| SOC 2 | CC9.2 Vendor and business partner risk |
| HIPAA | 164.308(b)(1) Business associate contracts |
| HIPAA | 164.308(b)(3) Written contract or other arrangement |
| HIPAA | 164.314(a)(1) Business associate contracts or other arrangements |
| HIPAA | 164.314(a)(2)(i) Business associate contracts |
| HIPAA | 164.314(a)(2)(ii) Other arrangements |
| HIPAA | 164.314(a)(2)(iii) Business associate contracts with subcontractors |

## BL-CP-02 — A continuity plan keeps the system available through disruption, and it is tested

A plan sets the system's recovery objectives and priorities and how it keeps running or is restored, including in an emergency, and is tested at least yearly.

Checks: `chk-continuity-plan` (A tested continuity plan sets the system's recovery objectives).

| Framework | Requirement |
|---|---|
| 800-53 | CP-2 Contingency Plan |
| 800-53 | CP-4 Contingency Plan Testing |
| 800-53 | CP-8 Telecommunications Services |
| ISO 27001 | A.5.30 ICT readiness for business continuity |
| ISO 27001 | A.5.29 Information security during disruption |
| SOC 2 | CC9.1 Business disruption risk mitigation |
| HIPAA | 164.308(a)(7)(i) Contingency plan |
| HIPAA | 164.308(a)(7)(ii)(B) Disaster recovery plan |
| HIPAA | 164.308(a)(7)(ii)(C) Emergency mode operation plan |
| HIPAA | 164.312(a)(2)(ii) Emergency access procedure |

## BL-PL-04 — The legal, regulatory and contractual requirements on the system are known

The laws, regulations and contracts that set security requirements for the system are identified with how each is met, and reviewed at least yearly.

Checks: `chk-legal-requirements` (The legal, regulatory and contractual security requirements are recorded with how each is met).

| Framework | Requirement |
|---|---|
| ISO 27001 | A.5.31 Legal, statutory, regulatory and contractual requirements |
| HIPAA | 164.314(b)(1) Requirements for group health plans |
| HIPAA | 164.314(b)(2) Implementation specifications (group health plans) |

## BL-MP-01 — Records are kept as long as required and information is deleted when it is not

Records are protected and kept for their required periods; information is deleted when no longer needed; and media and components are sanitized before disposal or reuse.

Checks: `chk-records-retention` (Records are protected and kept for their required periods), `chk-information-deleted` (Information is deleted when no longer needed, and media are sanitized).

| Framework | Requirement |
|---|---|
| 800-53 | MP-6 Media Sanitization |
| 800-53 | SI-12 Information Management and Retention |
| 800-53 | SR-12 Component Disposal |
| 800-171 | 03.08.03 Media Sanitization |
| 800-171 | 03.14.08 Information Management and Retention |
| ISO 27001 | A.5.33 Protection of records |
| ISO 27001 | A.8.10 Information deletion |
| ISO 27001 | A.7.10 Storage media |
| ISO 27001 | A.7.14 Secure disposal or re-use of equipment |
| SOC 2 | CC6.5 Asset disposal |
| HIPAA | 164.310(d)(2)(i) Disposal |
| HIPAA | 164.310(d)(2)(ii) Media re-use |

## BL-PS-02 — People are screened and bound to security, with sanctions for breaches

People are screened before they get access in proportion to the risk of their role, their terms of employment or engagement state their security responsibilities, and breaches have consequences.

Checks: `chk-personnel-security` (People are screened, their terms state their security duties, and breaches have consequences).

| Framework | Requirement |
|---|---|
| 800-53 | MA-5 Maintenance Personnel |
| 800-53 | PS-2 Position Risk Designation |
| 800-53 | PS-3 Personnel Screening |
| 800-53 | PS-8 Personnel Sanctions |
| 800-53 | PS-9 Position Descriptions |
| 800-171 | 03.09.01 Personnel Screening |
| ISO 27001 | A.6.1 Screening |
| ISO 27001 | A.6.2 Terms and conditions of employment |
| ISO 27001 | A.6.4 Disciplinary process |
| HIPAA | 164.308(a)(1)(ii)(C) Sanction policy |
| HIPAA | 164.308(a)(3)(ii)(B) Workforce clearance procedure |

## BL-PE-01 — The places that hold the system's equipment and information are physically protected

The premises, equipment and supporting services that hold or carry the system's information are physically and environmentally protected, or that protection is inherited from a provider whose assurance is checked.

Checks: `chk-physical-provider` (Physical protection inherited from a provider is backed by its assurance), `chk-physical-premises` (The organization's own premises and off-site work are protected).

| Framework | Requirement |
|---|---|
| 800-53 | PE-2 Physical Access Authorizations |
| 800-53 | PE-3 Physical Access Control |
| 800-53 | PE-4 Access Control for Transmission |
| 800-53 | PE-5 Access Control for Output Devices |
| 800-53 | PE-6 Monitoring Physical Access |
| 800-53 | PE-8 Visitor Access Records |
| 800-53 | PE-9 Power Equipment and Cabling |
| 800-53 | PE-10 Emergency Shutoff |
| 800-53 | PE-11 Emergency Power |
| 800-53 | PE-12 Emergency Lighting |
| 800-53 | PE-13 Fire Protection |
| 800-53 | PE-14 Environmental Controls |
| 800-53 | PE-15 Water Damage Protection |
| 800-53 | PE-16 Delivery and Removal |
| 800-53 | PE-17 Alternate Work Site |
| 800-171 | 03.04.12 System and Component Configuration for High-Risk Areas |
| 800-171 | 03.10.01 Physical Access Authorizations |
| 800-171 | 03.10.02 Monitoring Physical Access |
| 800-171 | 03.10.06 Alternate Work Site |
| 800-171 | 03.10.07 Physical Access Control |
| 800-171 | 03.10.08 Access Control for Transmission |
| ISO 27001 | A.7.1 Physical security perimeters |
| ISO 27001 | A.7.2 Physical entry |
| ISO 27001 | A.7.3 Securing offices, rooms and facilities |
| ISO 27001 | A.7.4 Physical security monitoring |
| ISO 27001 | A.7.5 Protecting against physical and environmental threats |
| ISO 27001 | A.7.6 Working in secure areas |
| ISO 27001 | A.7.7 Clear desk and clear screen |
| ISO 27001 | A.7.8 Equipment siting and protection |
| ISO 27001 | A.7.9 Security of assets off-premises |
| ISO 27001 | A.7.10 Storage media |
| ISO 27001 | A.7.11 Supporting utilities |
| ISO 27001 | A.7.12 Cabling security |
| ISO 27001 | A.7.13 Equipment maintenance |
| ISO 27001 | A.7.14 Secure disposal or re-use of equipment |
| SOC 2 | CC6.4 Physical access restricted |
| HIPAA | 164.310(a)(1) Facility access controls |
| HIPAA | 164.310(a)(2)(i) Contingency operations |
| HIPAA | 164.310(a)(2)(ii) Facility security plan |
| HIPAA | 164.310(a)(2)(iii) Access control and validation procedures |
| HIPAA | 164.310(a)(2)(iv) Maintenance records |

## BL-SR-02 — Supply-chain risk is managed, including for outsourced development

A plan manages the supply chain's risks: security requirements go into what is acquired and outsourced, suppliers are assessed, outsourced development is directed and monitored, and suppliers agree to report compromises.

Checks: `chk-supply-chain-risk` (A supply-chain risk plan puts security into what is acquired and outsourced).

| Framework | Requirement |
|---|---|
| 800-53 | SA-4 Acquisition Process |
| 800-53 | SR-2 Supply Chain Risk Management Plan |
| 800-53 | SR-5 Acquisition Strategies, Tools, and Methods |
| 800-53 | SR-6 Supplier Assessments and Reviews |
| 800-53 | SR-8 Notification Agreements |
| 800-171 | 03.17.01 Supply Chain Risk Management Plan |
| 800-171 | 03.17.02 Acquisition Strategies, Tools, and Methods |
| 800-171 | 03.17.03 Supply Chain Requirements and Processes |
| ISO 27001 | A.5.21 Managing information security in the ICT supply chain |
| ISO 27001 | A.8.30 Outsourced development |

## BL-SI-01 — Flaws are remediated within a defined window (extended)

Findings carry a severity and a deadline, and the deadline is met or exceptions are recorded.

Checks: `chk-threat-intelligence` (Security advisories and threat information reach someone who acts on them).

| Framework | Requirement |
|---|---|
| 800-53 | SI-5 Security Alerts, Advisories, and Directives |
| 800-171 | 03.14.03 Security Alerts, Advisories, and Directives |
| ISO 27001 | A.5.6 Contact with special interest groups |
| ISO 27001 | A.5.7 Threat intelligence |

## BL-IR-01 — An incident response process exists and has been exercised (extended)

Roles, thresholds and notification paths are defined and have been run at least once.

Checks: `chk-incident-response-plan` (An incident response plan sets out how incidents are handled and what is learned).

| Framework | Requirement |
|---|---|
| 800-53 | IR-3 Incident Response Testing |
| 800-171 | 03.06.05 Incident Response Plan |
| ISO 27001 | A.5.27 Learning from information security incidents |
| HIPAA | 164.308(a)(6)(i) Security incident procedures |

## BL-IR-02 — Security events are assessed and closed only with evidence (extended)

Every security event is recorded, assessed by an accountable human, and closed only when evidence shows it is resolved; an AI agent may draft but never assesses or closes, and a closer who is not independent of the work says so.

Checks: `chk-event-reporting-and-evidence` (Anyone can report a security event, and evidence is kept intact).

| Framework | Requirement |
|---|---|
| ISO 27001 | A.5.28 Collection of evidence |
| ISO 27001 | A.6.8 Information security event reporting |

## BL-AC-01 — Account lifecycle is managed and evidenced (extended)

Accounts are provisioned, reviewed and revoked through a recorded process.

Checks: `chk-joiners-movers-leavers` (Access is authorized before it is granted and removed when people leave or move).

| Framework | Requirement |
|---|---|
| 800-53 | PS-4 Personnel Termination |
| 800-53 | PS-5 Personnel Transfer |
| 800-171 | 03.09.02 Personnel Termination and Transfer |
| ISO 27001 | A.6.5 Responsibilities after termination or change of employment |
| HIPAA | 164.308(a)(3)(ii)(A) Authorization and/or supervision |
| HIPAA | 164.308(a)(3)(ii)(C) Termination procedures |
| HIPAA | 164.308(a)(4)(ii)(B) Access authorization |
| HIPAA | 164.308(a)(4)(ii)(C) Access establishment and modification |

## BL-CM-02 — Changes are reviewed before they reach production (extended)

A second pair of eyes is required on changes to the protected branch.

Checks: `chk-source-and-change-access` (Access to the source code and to make changes is limited and analysed).

| Framework | Requirement |
|---|---|
| 800-53 | CM-5 Access Restrictions for Change |
| 800-53 | SA-10 Developer Configuration Management |
| 800-171 | 03.04.04 Impact Analyses |
| 800-171 | 03.04.05 Access Restrictions for Change |
| ISO 27001 | A.8.4 Access to source code |
