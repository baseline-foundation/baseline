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
| NIST SP 800-53 r5 | base controls in the moderate baseline; a mapping to an enhancement counts for its control | NIST's OSCAL catalog and resolved moderate profile (usnistgov/oscal-content) |
| NIST SP 800-171 r3 | requirements not withdrawn | NIST's OSCAL catalog |
| ISO/IEC 27001:2022 | Annex A controls | Annex A numbering; titles abbreviated |
| SOC 2 (TSC 2017) | common criteria CC1–CC9; the optional categories (A, C, PI, P) are listed but not counted | TSC numbering; titles abbreviated |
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
