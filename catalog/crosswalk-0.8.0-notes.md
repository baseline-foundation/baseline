# Crosswalk 0.8.0 — mapping notes

This release adds 5 new AI controls (BL-AI-11 to BL-AI-15) and extends 4 others (BL-AI-01, 06, 09 and 10). With them, every ISO/IEC 42001:2023 Annex A control (38 of 38) and every NIST AI RMF 1.0 subcategory Baseline lists (72 of 72) has a Baseline control mapped to it.

Each control takes the requirements that the coverage audit planned for it. These mappings are proposals and still need review, like the rest of the crosswalk (status: seed):

- An AI agent (Claude) drafted them on 2026-12-26. The maintainer approved this release and has approved publishing AI-drafted mappings as proposals.
- The ISO 42001 titles here are abbreviated. A person should check them against a licensed copy of the standard.
- The AI RMF subcategories should be checked against NIST AI 100-1.

Eight earlier AI mappings were moved after a separate review by another AI agent, because they fit poorly where they were:

| Requirement | Was | Now |
|---|---|---|
| ISO 42001 A.6.2.8 (event logs) | BL-AI-10 | BL-AI-05 |
| ISO 42001 A.4.5 (human resources) | BL-AI-03 | BL-AI-12 |
| AI RMF GOVERN 1.2 | BL-AI-10 | BL-AI-09 |
| AI RMF MAP 1.5 | BL-AI-07 | BL-AI-12 |
| AI RMF MAP 2.2 | BL-AI-02 | BL-AI-15 |
| AI RMF MEASURE 2.6 | BL-AI-05 | BL-AI-14 |
| AI RMF MEASURE 3.3 | BL-AI-08 | BL-AI-11 |
| AI RMF MANAGE 2.2 | BL-AI-04 | BL-AI-14 |

ISO 42001 A.6.2.4 and A.6.2.6 were also added to BL-AI-14.

Every new check is a judgment check: an accountable person answers it with cited evidence. The AI RMF's measurement subcategories were planned as scripts. They are judgment checks for now, citing the organization's own evaluation records; a deterministic check for an evaluation record may follow.

## BL-AI-11 — Concerns about AI systems can be raised, and outside parties are told what they must be

People can raise concerns about the organization's AI systems through a known, protected channel and the concerns are handled; and the organization tells outside parties what it has committed to tell them, and takes in their feedback.

Checks: `chk-ai-concern-reporting` (Concerns about AI systems can be raised safely and are handled), `chk-ai-external-reporting` (Outside parties are told what they must be, and their feedback is used).

| Framework | Requirement |
|---|---|
| ISO 42001 | A.3.3 Reporting of concerns |
| ISO 42001 | A.8.3 External reporting |
| AI RMF | GOVERN 5.1  |
| AI RMF | GOVERN 5.2  |

## BL-AI-12 — AI risks and impacts are assessed and treated, with human oversight defined

Before an AI system is used, and when it changes, its purpose, context, benefits, costs and its impacts on people and society are assessed and recorded; each risk has a decided treatment and an accountable decision-maker; and the people overseeing it, and how, are defined.

Checks: `chk-ai-impact-assessment` (Each AI system's purpose, context and impacts are assessed and recorded), `chk-ai-risk-treatment` (Each AI risk has a decided treatment, a decision-maker, and its residual risk recorded), `chk-ai-oversight-roles` (Human oversight of each AI system is defined, staffed and supported).

| Framework | Requirement |
|---|---|
| ISO 42001 | A.5.2 AI system impact assessment process |
| ISO 42001 | A.5.3 Documentation of AI system impact assessments |
| ISO 42001 | A.5.4 Assessing AI system impact on individuals or groups |
| ISO 42001 | A.5.5 Assessing societal impacts of AI systems |
| AI RMF | GOVERN 2.3  |
| AI RMF | GOVERN 3.1  |
| AI RMF | GOVERN 3.2  |
| AI RMF | GOVERN 4.1  |
| AI RMF | GOVERN 4.2  |
| AI RMF | GOVERN 4.3  |
| AI RMF | MAP 1.2  |
| AI RMF | MAP 1.3  |
| AI RMF | MAP 1.4  |
| AI RMF | MAP 1.6  |
| AI RMF | MAP 3.1  |
| AI RMF | MAP 3.2  |
| AI RMF | MAP 3.3  |
| AI RMF | MAP 3.4  |
| AI RMF | MAP 3.5  |
| AI RMF | MAP 5.1  |
| AI RMF | MAP 5.2  |
| AI RMF | MANAGE 1.1  |
| AI RMF | MANAGE 1.2  |
| AI RMF | MANAGE 1.3  |
| AI RMF | MANAGE 1.4  |

## BL-AI-13 — AI systems are developed responsibly to a specification, and can be switched off

AI systems are developed to responsible-development objectives through defined processes and against a recorded specification; and each can be superseded, disengaged or switched off, with procedures for risks that were not foreseen.

Checks: `chk-ai-development-process` (AI systems are developed through defined processes against a specification), `chk-ai-deactivation` (Each AI system can be switched off, and unforeseen risks have a response).

| Framework | Requirement |
|---|---|
| ISO 42001 | A.6.1.2 Objectives for responsible development of AI system |
| ISO 42001 | A.6.1.3 Processes for responsible AI system design and development |
| ISO 42001 | A.6.2.2 AI system requirements and specification |
| AI RMF | MANAGE 2.1  |
| AI RMF | MANAGE 2.3  |
| AI RMF | MANAGE 2.4  |

## BL-AI-14 — AI system performance and trustworthiness are measured and monitored

The organization measures what matters about each AI system (validity, reliability, safety, security, privacy, fairness, explainability and environmental impact, as they apply) against chosen metrics, monitors them in use, and acts on what it finds and on feedback.

Checks: `chk-ai-evaluation-plan` (The metrics for each AI system are chosen, reviewed, and assessed independently), `chk-ai-evaluation-results` (Each AI system's evaluation results are recorded and current), `chk-ai-monitoring-feedback` (AI systems are monitored in use, and findings and feedback lead to change).

| Framework | Requirement |
|---|---|
| AI RMF | MEASURE 1.1  |
| AI RMF | MEASURE 1.2  |
| AI RMF | MEASURE 1.3  |
| AI RMF | MEASURE 2.1  |
| AI RMF | MEASURE 2.3  |
| AI RMF | MEASURE 2.4  |
| AI RMF | MEASURE 2.5  |
| AI RMF | MEASURE 2.8  |
| AI RMF | MEASURE 2.9  |
| AI RMF | MEASURE 2.10  |
| AI RMF | MEASURE 2.11  |
| AI RMF | MEASURE 2.12  |
| AI RMF | MEASURE 2.13  |
| AI RMF | MEASURE 3.1  |
| AI RMF | MEASURE 3.2  |
| AI RMF | MEASURE 4.1  |
| AI RMF | MEASURE 4.2  |
| AI RMF | MEASURE 4.3  |
| AI RMF | MANAGE 4.2  |

## BL-AI-15 — Users and interested parties get the information they need about AI systems

The people who use an AI system, and other interested parties including customers, are given the documentation and information they need about it, and the organization meets its obligations to customers for AI.

Checks: `chk-ai-user-information` (Users, customers and interested parties are told what they need about AI systems).

| Framework | Requirement |
|---|---|
| ISO 42001 | A.8.2 System documentation and information for users |
| ISO 42001 | A.8.5 Information for interested parties |
| ISO 42001 | A.10.4 Customers |

## BL-AI-01 — AI systems and agents are inventoried (extended)

Checks: `chk-ai-tooling-documented` (The tools and computing resources each AI system uses are documented).

| Framework | Requirement |
|---|---|
| ISO 42001 | A.4.4 Tooling resources |

## BL-AI-06 — AI suppliers are classified and contracted (extended)

Checks: `chk-ai-third-party-components` (Risks from third-party AI components and pre-trained models are controlled).

| Framework | Requirement |
|---|---|
| AI RMF | MAP 4.2  |
| AI RMF | MANAGE 3.2  |

## BL-AI-09 — AI acceptable use is governed and understood (extended)

Checks: `chk-ai-policy-reviewed` (The AI policy is reviewed, and sets risk tolerance, objectives and decommissioning).

| Framework | Requirement |
|---|---|
| ISO 42001 | A.2.4 Review of the AI policy |
| ISO 42001 | A.9.3 Objectives for responsible use of AI system |
| AI RMF | GOVERN 1.3  |
| AI RMF | GOVERN 1.4  |
| AI RMF | GOVERN 1.7  |

## BL-AI-10 — Training and fine-tuning data provenance is recorded (extended)

Checks: `chk-ai-data-documented` (The data each AI system uses is documented, and its preparation defined).

| Framework | Requirement |
|---|---|
| ISO 42001 | A.4.3 Data resources |
| ISO 42001 | A.7.2 Data for development and enhancement of AI system |
| ISO 42001 | A.7.6 Data preparation |
