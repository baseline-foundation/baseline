# Coverage — every requirement, and where Baseline stands on it

`catalog/requirements.json` lists every requirement in the seven frameworks the crosswalk
maps to. `catalog/coverage.json` says, for each requirement that counts, which Baseline
controls map it or where it is planned to go. `tools/coverage.py` computes it, and the
self-test (gate 18) fails if:

- a mapping points at a requirement that does not exist, or was withdrawn (it names what
  replaced it);
- a counted requirement has no mapping and no planned home;
- a requirement is planned for a control that now exists but does not map it; or
- `coverage.json` is not what the crosswalk gives now;
- a framework's list, its counted requirements or its withdrawn ones do not match the
  numbers its source has (pinned in `tools/coverage.py`, so a deleted requirement or a
  changed flag is caught);
- a mapped requirement still carries a plan, or a plan's action is not `new` or `extend`, or
  extends a control that does not exist.

A mapping to a withdrawn requirement is refused with what replaced it, as NIST's catalogs
record it (`replaced_by`).

So Baseline cannot quietly lose track of a requirement, and a new control cannot ship
without its mappings being accounted for.

## What counts

| Framework | Counted | Source of the list |
|---|---|---|
| NIST SP 800-53 r5 | controls and control enhancements in the moderate baseline; a mapping to an enhancement also counts for its base control | NIST's OSCAL catalog and resolved moderate profile (usnistgov/oscal-content) |
| NIST SP 800-171 r3 | requirements not withdrawn | NIST's OSCAL catalog |
| ISO/IEC 27001:2022 | Annex A controls | Annex A numbering; titles abbreviated |
| SOC 2 (TSC 2017) | every criterion: the common criteria CC1–CC9 and the optional categories A, C, PI and P (each decided per system) | TSC numbering; titles abbreviated |
| HIPAA Security Rule | standards and implementation specifications; a standard named by its paragraph counts through `aliases` | 45 CFR 164.308, .310, .312, .314 and .316 |
| ISO/IEC 42001:2023 | Annex A controls | Annex A numbering; titles abbreviated |
| NIST AI RMF 1.0 | subcategories | AI 100-1 numbering; titles to be added |

Only the NIST lists come from official machine-readable sources. The ISO lists need checking
against a licensed copy, and the SOC 2, HIPAA and AI RMF lists against the published texts.

## Planned homes

Each unmapped requirement carries `planned`: the Baseline control meant to take it, and what
kind of check it needs:

- **script:** decidable from code or configuration;
- **judgment:** a person's answer with evidence;
- **organizational:** physical, personnel or media. A software-only system usually scopes
  these out once, with a reason, but Baseline still asks, so that silence is never an answer.

The plans came from a first pass by an AI agent on 2026-12-24 and are proposals until the
control ships. Each mapping is researched against its source text before it does.


## General plans for requirements mapped only through AI controls (0.12.0)

In the general frameworks, some requirements are mapped today only through BL-AI controls. A system that uses no AI scopes those controls out, so the requirements would go untested without anyone noticing. Each one records, as `general_plan` in `catalog/requirements.json`, the general control planned to take it. `tools/coverage.py` fails if one is missing or names an AI control.

| Requirement | Mapped today through | Planned general control |
|---|---|---|
| 800-53 AT-2 Literacy Training and Awareness | BL-AI-09 | BL-AT-01 (new) |
| 800-53 CM-4 Impact Analyses | BL-AI-02 | BL-CM-02 (extend, with a judgment check that each change records its security impact) |
| 800-53 CM-8 System Component Inventory | BL-AI-01, BL-AI-07 | BL-CM-05 (new) |
| 800-53 PL-4 Rules of Behavior | BL-AI-09 | BL-PS-01 (new) |
| 800-53 SA-9 External System Services | BL-AI-06 | BL-SR-01 (new) |
| 800-53 SI-12 Information Management and Retention | BL-AI-10 | BL-MP-01 (new) |
| ISO 27001 A.5.9 Inventory of information and other associated assets | BL-AI-01 | BL-CM-05 (new) |
| ISO 27001 A.5.19 Information security in supplier relationships | BL-AI-06 | BL-SR-01 (new) |
| ISO 27001 A.5.21 Managing information security in the ICT supply chain | BL-AI-06 | BL-SR-02 (new) |
| ISO 27001 A.5.34 Privacy and protection of PII | BL-AI-10 | BL-PT-01 (new) |
| ISO 27001 A.6.3 Information security awareness, education and training | BL-AI-09 | BL-AT-01 (new) |
| ISO 27001 A.8.12 Data leakage prevention | BL-AI-10 | BL-MP-01 (new) |
| SOC 2 CC1.4 Commitment to competence | BL-AI-09 | BL-AT-01 (new) |
| SOC 2 CC2.2 Internal communication | BL-AI-09 | BL-GV-01 (new) |
| SOC 2 CC3.2 Risk identification and analysis | BL-AI-01, BL-AI-07, BL-AI-10 | BL-RA-02 (new) |
| SOC 2 CC9.2 Vendor and business partner risk | BL-AI-06 | BL-SR-01 (new) |
| SOC 2 P4.1 Use of personal information limited | BL-AI-10 | BL-PT-01 (new) |

Also re-planned: SP 800-171 03.15.03 (Rules of Behavior) from BL-AI-09 to BL-PS-01, and 03.04.04 (Impact Analyses) to extend BL-CM-02, as CM-4 is.
