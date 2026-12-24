# Crosswalk 0.6.0 — mapping notes

**Added mappings**
- BL-CM-02 (changes are reviewed before they reach production) now also maps SP 800-53 r5 **CM-4** (Impact Analyses) and SP 800-171 r3 **03.04.04** (Impact Analyses). The review a change must pass before it is merged is where its security impact is weighed. CM-4 had been mapped only through BL-AI-02, an AI control. 03.04.04 had been planned to extend BL-CM-02; this carries that plan out.

**General plans for requirements mapped only through AI controls**
Fifteen requirements in the general frameworks were mapped only through BL-AI controls. A system that uses no AI scopes those controls out, which left the requirements untested without anyone seeing it. Each now records the general control planned to take it, in `catalog/requirements.json` as `general_plan`. The report shows that control when the AI controls are scoped out.

| Requirement | Mapped today through | Planned general control |
|---|---|---|
| 800-53 AT-2 Literacy Training and Awareness | BL-AI-09 | BL-AT-01 |
| 800-53 CM-8 System Component Inventory | BL-AI-01, BL-AI-07 | BL-CM-05 |
| 800-53 PL-4 Rules of Behavior | BL-AI-09 | BL-PS-01 |
| 800-53 SA-9 External System Services | BL-AI-06 | BL-SR-01 |
| 800-53 SI-12 Information Management and Retention | BL-AI-10 | BL-MP-01 |
| ISO 27001 A.5.9 Inventory of information and other associated assets | BL-AI-01 | BL-CM-05 |
| ISO 27001 A.5.19 Information security in supplier relationships | BL-AI-06 | BL-SR-01 |
| ISO 27001 A.5.21 Managing information security in the ICT supply chain | BL-AI-06 | BL-SR-02 |
| ISO 27001 A.5.34 Privacy and protection of PII | BL-AI-10 | BL-PT-01 |
| ISO 27001 A.6.3 Information security awareness, education and training | BL-AI-09 | BL-AT-01 |
| ISO 27001 A.8.12 Data leakage prevention | BL-AI-10 | BL-MP-01 |
| SOC 2 CC1.4 Commitment to competence | BL-AI-09 | BL-AT-01 |
| SOC 2 CC2.2 Internal communication | BL-AI-09 | BL-GV-01 |
| SOC 2 CC3.2 Risk identification and analysis | BL-AI-01, BL-AI-07, BL-AI-10 | BL-RA-02 |
| SOC 2 CC9.2 Vendor and business partner risk | BL-AI-06 | BL-SR-01 |

`tools/coverage.py --check` now fails if a requirement outside the two AI frameworks is mapped only through AI controls without a general plan. The same gap cannot open again unseen.
